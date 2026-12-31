//go:build linux

package agent

import (
	"encoding/binary"
	"errors"
	"log"
	"net"

	"github.com/buildlens/buildlens/pkg/runschema"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// maxSNIFlows bounds the table of flows whose ClientHello was successfully
// parsed. SYNs and other packets do not mark a flow as seen. When full the
// table resets — worst case is a duplicate event, never a missed new host.
const maxSNIFlows = 4096

// sniffSNI reads TLS ClientHellos to port 443 on every interface until stop
// closes, emitting one "sni" event per connection. It fails open like the DNS
// sniffer: no handshake observed, destinations stay as IPs (or DNS names).
// Returns the number of events emitted.
func sniffSNI(emit func(runschema.Event), stop <-chan struct{}, debug bool) int {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		log.Printf("BuildLens agent: SNI capture unavailable (%v); hostnames fall back to DNS", err)
		return 0
	}
	defer unix.Close(fd)

	raw, err := bpf.Assemble(sniFilter)
	if err != nil {
		log.Printf("BuildLens agent: SNI filter assemble failed (%v); hostnames fall back to DNS", err)
		return 0
	}
	prog := make([]unix.SockFilter, len(raw))
	for i, r := range raw {
		prog[i] = unix.SockFilter{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER,
		&unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}); err != nil {
		log.Printf("BuildLens agent: SNI filter attach failed (%v); hostnames fall back to DNS", err)
		return 0
	}
	const ethPAll = unix.ETH_P_ALL<<8&0xff00 | unix.ETH_P_ALL>>8 // htons, amd64 only
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: ethPAll}); err != nil {
		log.Printf("BuildLens agent: SNI capture bind failed (%v); hostnames fall back to DNS", err)
		return 0
	}
	// Packet timestamps let the correlator match this ClientHello to a nearby
	// connect event. The ClientHello normally arrives just after connect().
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TIMESTAMPNS, 1)
	// Wake up periodically to notice stop.
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 200_000})

	seen := map[string]struct{}{}
	count := 0
	buf := make([]byte, 65536)
	oob := make([]byte, unix.CmsgSpace(16))
	for {
		select {
		case <-stop:
			return count
		default:
		}
		n, oobn, _, _, err := unix.Recvmsg(fd, buf, oob, 0)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			log.Printf("BuildLens agent: SNI capture stopped: %v", err)
			return count
		}
		if n < 0 {
			continue
		}
		if n > len(buf) {
			n = len(buf)
		}
		if oobn < 0 {
			oobn = 0
		}
		if oobn > len(oob) {
			oobn = len(oob)
		}
		pkt := buf[:n]
		flow := sniFlowKey(pkt)
		if flow == "" {
			continue
		}
		if _, dup := seen[flow]; dup {
			continue
		}
		sni, dst, ok := parseClientHelloSNI(pkt)
		if !ok {
			continue
		}
		sourceIP, destIP, sourcePort, destPort, ok := tcpFlow(pkt)
		if !ok {
			continue
		}
		if dst != destIP {
			continue
		}
		if len(seen) >= maxSNIFlows {
			seen = map[string]struct{}{}
		}
		seen[flow] = struct{}{}
		// Packet sockets may deliver both loopback directions; after a valid
		// ClientHello the flow table suppresses the duplicate safely.
		if debug {
			log.Printf("[debug] sni host=%s ip=%s", sni, dst)
		}
		emit(runschema.Event{
			Kind: "sni", TS: packetTime(oob[:oobn]), Host: sni, Dest: dst,
			Source: sourceIP, SourcePort: sourcePort, DestPort: destPort,
		})
		count++
	}
}

// sniFlowKey identifies a TCP flow by endpoints so only its first packet is
// parsed. Empty when the packet isn't TCP-shaped (IPv4 or IPv6).
func sniFlowKey(pkt []byte) string {
	switch {
	case len(pkt) >= 20 && pkt[0]>>4 == 4 && pkt[9] == 6:
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || len(pkt) < ihl+20 {
			return ""
		}
		tcp := pkt[ihl:]
		key := make([]byte, 0, 12)
		key = append(key, pkt[12:16]...)
		key = append(key, tcp[0:4]...)
		key = append(key, pkt[16:20]...)
		return string(key)
	case len(pkt) >= 60 && pkt[0]>>4 == 6 && pkt[6] == 6:
		tcp := pkt[40:]
		key := make([]byte, 0, 36)
		key = append(key, pkt[8:24]...)
		key = append(key, tcp[0:4]...)
		key = append(key, pkt[24:40]...)
		return string(key)
	default:
		return ""
	}
}

// tcpFlow returns the packet's IP addresses and TCP ports in host byte order.
// It is called after ClientHello parsing and still validates its own bounds.
func tcpFlow(pkt []byte) (sourceIP, destinationIP string, sourcePort, destinationPort uint16, ok bool) {
	var tcp []byte
	var source, destination net.IP
	switch {
	case len(pkt) >= 20 && pkt[0]>>4 == 4 && pkt[9] == 6:
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || len(pkt) < ihl+4 {
			return "", "", 0, 0, false
		}
		source, destination = net.IP(pkt[12:16]), net.IP(pkt[16:20])
		tcp = pkt[ihl:]
	case len(pkt) >= 60 && pkt[0]>>4 == 6 && pkt[6] == 6:
		source, destination = net.IP(pkt[8:24]), net.IP(pkt[24:40])
		tcp = pkt[40:]
	default:
		return "", "", 0, 0, false
	}
	return source.String(), destination.String(), binary.BigEndian.Uint16(tcp[:2]), binary.BigEndian.Uint16(tcp[2:4]), true
}
