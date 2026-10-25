//go:build linux

package agent

import (
	"net"
	"testing"
)

func TestTCPFlow(t *testing.T) {
	v4 := ipv4(6, tcpHeader(41000, 443, nil))
	copy(v4[12:16], net.ParseIP("192.0.2.10").To4())
	copy(v4[16:20], net.ParseIP("198.51.100.20").To4())
	if src, dst, sport, dport, ok := tcpFlow(v4); !ok || src != "192.0.2.10" || dst != "198.51.100.20" || sport != 41000 || dport != 443 {
		t.Fatalf("IPv4 flow = %q, %q, %d, %d, %v", src, dst, sport, dport, ok)
	}

	v6 := ipv6(6, tcpHeader(42000, 8443, nil))
	copy(v6[8:24], net.ParseIP("2001:db8::10"))
	copy(v6[24:40], net.ParseIP("2001:db8::20"))
	if src, dst, sport, dport, ok := tcpFlow(v6); !ok || src != "2001:db8::10" || dst != "2001:db8::20" || sport != 42000 || dport != 8443 {
		t.Fatalf("IPv6 flow = %q, %q, %d, %d, %v", src, dst, sport, dport, ok)
	}

	for _, bad := range [][]byte{nil, {0x45}, ipv4(17, tcpHeader(1, 443, nil)), ipv4(6, []byte{1, 2, 3})} {
		if _, _, _, _, ok := tcpFlow(bad); ok {
			t.Errorf("accepted malformed/non-TCP packet %x", bad)
		}
	}
}
