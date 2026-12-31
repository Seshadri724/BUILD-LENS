//go:build linux

package agent

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/buildlens/buildlens/pkg/correlate"
	"github.com/buildlens/buildlens/pkg/runschema"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// Record loads eBPF probes, attaches to kernel tracepoints, enriches events with
// procfs metadata (/proc/<pid>/cmdline, cwd, exe, env names), and streams to JSONL.
func Record(opts RecordOptions) error {
	startTime := time.Now()
	selfPID := uint32(os.Getpid())

	if dir := filepath.Dir(opts.OutPath); dir != "" && dir != "." {
		_ = mkdirPrivate(dir)
	}

	readyPath := opts.OutPath + ".ready"
	donePath := opts.OutPath + ".done"

	// Fail-open check: BTF must be present on Linux runner
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); os.IsNotExist(err) {
		log.Printf("BuildLens agent: /sys/kernel/btf/vmlinux missing — operating in fail-open mode")
		_ = writeFilePrivate(readyPath, []byte("ready\n"))
		defer os.Remove(readyPath)

		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		defer signal.Stop(sigCh)
		if opts.Duration > 0 {
			select {
			case <-sigCh:
			case <-time.After(opts.Duration):
			}
		} else {
			<-sigCh
		}
		_ = writeFilePrivate(donePath, []byte("done\n"))
		return nil
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		return fmt.Errorf("remove memlock rlimit: %w", err)
	}

	objs := AgentObjects{}
	if err := LoadAgentObjects(&objs, nil); err != nil {
		return fmt.Errorf("load eBPF objects: %w", err)
	}
	defer objs.Close()

	probes := opts.Probes
	if probes == "" {
		probes = "all"
	}

	var probesAttached []string
	knownBlindSpots := DefaultKnownBlindSpots()
	addBlindSpot := func(s string) {
		knownBlindSpots = append(knownBlindSpots, s)
	}

	if probes == "all" || probes == "exec" {
		execTp, err := link.Tracepoint("sched", "sched_process_exec", objs.HandleExec, nil)
		if err != nil {
			return fmt.Errorf("attach exec tracepoint: %w", err)
		}
		defer execTp.Close()
		probesAttached = append(probesAttached, "sched_process_exec")

		exitTp, err := link.Tracepoint("sched", "sched_process_exit", objs.HandleExit, nil)
		if err != nil {
			log.Printf("BuildLens agent: sched_process_exit unavailable (%v); continuing without exit events", err)
			addBlindSpot("sched_process_exit_unavailable")
		} else {
			defer exitTp.Close()
			probesAttached = append(probesAttached, "sched_process_exit")
		}
	}

	if probes == "all" || probes == "open" {
		openatTp, err := link.Tracepoint("syscalls", "sys_enter_openat", objs.HandleOpenat, nil)
		if err != nil {
			return fmt.Errorf("attach openat tracepoint: %w", err)
		}
		defer openatTp.Close()
		probesAttached = append(probesAttached, "sys_enter_openat")

		openatExitTp, err := link.Tracepoint("syscalls", "sys_exit_openat", objs.HandleOpenatExit, nil)
		if err != nil {
			return fmt.Errorf("attach openat exit tracepoint: %w", err)
		}
		defer openatExitTp.Close()
		probesAttached = append(probesAttached, "sys_exit_openat")

		// Legacy open(2) syscall tracepoints: fail-open on kernels without them.
		openTp, err := link.Tracepoint("syscalls", "sys_enter_open", objs.HandleOpen, nil)
		if err != nil {
			log.Printf("BuildLens agent: sys_enter_open unavailable (%v); continuing", err)
			addBlindSpot("sys_open_unavailable")
		} else {
			openExitTp, err := link.Tracepoint("syscalls", "sys_exit_open", objs.HandleOpenExit, nil)
			if err != nil {
				_ = openTp.Close()
				log.Printf("BuildLens agent: sys_exit_open unavailable (%v); continuing", err)
				addBlindSpot("sys_open_unavailable")
			} else {
				defer openTp.Close()
				defer openExitTp.Close()
				probesAttached = append(probesAttached, "sys_enter_open", "sys_exit_open")
			}
		}

		// openat2(2) syscall tracepoints (Linux 5.6+): fail-open on older kernels.
		openat2Tp, err := link.Tracepoint("syscalls", "sys_enter_openat2", objs.HandleOpenat2, nil)
		if err != nil {
			log.Printf("BuildLens agent: sys_enter_openat2 unavailable (%v); continuing", err)
			addBlindSpot("sys_openat2_unavailable")
		} else {
			openat2ExitTp, err := link.Tracepoint("syscalls", "sys_exit_openat2", objs.HandleOpenat2Exit, nil)
			if err != nil {
				_ = openat2Tp.Close()
				log.Printf("BuildLens agent: sys_exit_openat2 unavailable (%v); continuing", err)
				addBlindSpot("sys_openat2_unavailable")
			} else {
				defer openat2Tp.Close()
				defer openat2ExitTp.Close()
				probesAttached = append(probesAttached, "sys_enter_openat2", "sys_exit_openat2")
			}
		}
	}

	if probes == "all" || probes == "connect" {
		connectEntry, err := link.Kprobe("tcp_v4_connect", objs.HandleTcpConnectEntry, nil)
		if err != nil {
			return fmt.Errorf("attach tcp_v4_connect kprobe: %w", err)
		}
		defer connectEntry.Close()

		connectReturn, err := link.Kretprobe("tcp_v4_connect", objs.HandleTcpConnectReturn, nil)
		if err != nil {
			return fmt.Errorf("attach tcp_v4_connect kretprobe: %w", err)
		}
		defer connectReturn.Close()
		probesAttached = append(probesAttached, "tcp_v4_connect")

		connect6Entry, err := link.Kprobe("tcp_v6_connect", objs.HandleTcp6ConnectEntry, nil)
		if err != nil {
			return fmt.Errorf("attach tcp_v6_connect kprobe: %w", err)
		}
		defer connect6Entry.Close()

		connect6Return, err := link.Kretprobe("tcp_v6_connect", objs.HandleTcp6ConnectReturn, nil)
		if err != nil {
			return fmt.Errorf("attach tcp_v6_connect kretprobe: %w", err)
		}
		defer connect6Return.Close()
		probesAttached = append(probesAttached, "tcp_v6_connect")
	}

	if probes == "all" || probes == "send" {
		sendEntry, err := link.Kprobe("tcp_sendmsg", objs.HandleTcpSendmsgEntry, nil)
		if err != nil {
			return fmt.Errorf("attach tcp_sendmsg kprobe: %w", err)
		}
		defer sendEntry.Close()

		sendReturn, err := link.Kretprobe("tcp_sendmsg", objs.HandleTcpSendmsgReturn, nil)
		if err != nil {
			return fmt.Errorf("attach tcp_sendmsg kretprobe: %w", err)
		}
		defer sendReturn.Close()
		probesAttached = append(probesAttached, "tcp_sendmsg")
	}

	lsmBpf := readLSMBpf()
	kernelVersion := ReadKernelVersion()

	rd, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		return fmt.Errorf("open ring buffer reader: %w", err)
	}
	defer rd.Close()

	var enc *json.Encoder
	var outFile *os.File
	if !opts.NoJSON {
		f, err := os.OpenFile(opts.OutPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return fmt.Errorf("create events output file: %w", err)
		}
		chownFileToSudoCaller(f)
		defer f.Close()
		outFile = f
		enc = json.NewEncoder(f)
	}
	// The DNS/SNI/enforce sniffers write from their own goroutines.
	var encMu sync.Mutex
	emit := func(e runschema.Event) {
		if enc == nil {
			return
		}
		encMu.Lock()
		_ = enc.Encode(e)
		encMu.Unlock()
	}

	stopDNS := make(chan struct{})
	dnsDone := make(chan int, 1)
	stopSNI := make(chan struct{})
	sniDone := make(chan int, 1)
	if probes == "all" || probes == "dns" {
		go func() { dnsDone <- sniffDNS(emit, stopDNS, opts.Debug) }()
		go func() { sniDone <- sniffSNI(emit, stopSNI, opts.Debug) }()
	} else {
		dnsDone <- 0
		sniDone <- 0
	}

	// Enforce-audit hook: observe-only by a stronger mechanism. Any failure
	// (no cgroupv2, attach denied, verifier) fails open to plain observe.
	var enforce *enforceHandle
	stopEnforce := make(chan struct{})
	enforceDone := make(chan int, 1)
	if opts.Enforce == "audit" {
		if h, err := attachEnforceHook(); err != nil {
			log.Printf("BuildLens agent: enforce hook unavailable (%v); continuing observe-only", err)
			addBlindSpot("cgroup_connect_audit_unavailable")
			enforceDone <- 0
		} else {
			enforce = h
			probesAttached = append(probesAttached, "cgroup_connect_audit")
			go func() { enforceDone <- h.readEnforceEvents(emit, stopEnforce, opts.Debug) }()
		}
	} else {
		enforceDone <- 0
	}

	// Periodic heartbeat marker proves the agent stayed alive during the run.
	var heartbeatOK atomic.Bool
	stopHeartbeat := make(chan struct{})
	heartbeatDone := make(chan struct{})
	if opts.HeartbeatPath != "" {
		if writeHeartbeat(opts.HeartbeatPath) {
			heartbeatOK.Store(true)
		}
		go func() {
			defer close(heartbeatDone)
			ticker := time.NewTicker(2 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-stopHeartbeat:
					return
				case <-ticker.C:
					if writeHeartbeat(opts.HeartbeatPath) {
						heartbeatOK.Store(true)
					}
				}
			}
		}()
	} else {
		close(heartbeatDone)
	}

	// Signal readiness to workflow steps
	if err := writeFilePrivate(readyPath, []byte("ready\n")); err != nil {
		close(stopHeartbeat)
		<-heartbeatDone
		return fmt.Errorf("write readiness marker: %w", err)
	}
	defer os.Remove(readyPath)

	log.Printf("BuildLens agent: version=%q kernel=%s lsm_bpf=%v probes=%v (out=%s, debug=%v)",
		opts.Version, kernelVersion, lsmBpf, probesAttached, opts.OutPath, opts.Debug)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	doneReader := make(chan struct{})
	go func() {
		if opts.Duration > 0 {
			select {
			case <-sigCh:
			case <-time.After(opts.Duration):
			}
		} else {
			<-sigCh
		}
		_ = rd.Close()
		close(doneReader)
	}()

	var counts struct {
		exec, exit, open, connect, send, dropped uint64
	}

	for {
		record, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				break
			}
			log.Printf("ring buffer read error: %v", err)
			break
		}

		var ev rawEvent
		if err := binary.Read(bytes.NewReader(record.RawSample), binary.LittleEndian, &ev); err != nil {
			counts.dropped++
			continue
		}
		// Never emit or incriminate the agent's own /proc reads or teardown.
		if ev.PID == selfPID {
			continue
		}

		nowNano := time.Now().UnixNano()
		comm := cString(ev.Comm[:])
		stepName := ReadStepMarker(opts.StepMarkerPath)

		switch ev.Kind {
		case evtExec:
			counts.exec++
			// Live process metadata enrichment via /proc. Environ contributes
			// secret-bearing variable NAMES only (plus non-secret BUILDLENS_TOOL_CALL_ID);
			// secret values never leave the runner.
			cmdline := ReadProcessCmdline(ev.PID)
			cwd := ReadProcessCwd(ev.PID)
			exePath, exeDev, exeInode := ReadProcessExeMeta(ev.PID)
			envNames, toolCallID := ReadProcessEnvMeta(ev.PID)

			e := runschema.Event{
				Kind:       "exec",
				TS:         nowNano,
				PID:        ev.PID,
				PPID:       ev.PPID,
				Comm:       comm,
				Cmdline:    cmdline,
				Cwd:        cwd,
				EnvNames:   correlate.SensitiveEnvNames(envNames),
				StartNS:    ev.StartNS,
				ExePath:    exePath,
				ExeInode:   exeInode,
				ExeDev:     exeDev,
				StepName:   stepName,
				ToolCallID: toolCallID,
			}
			if opts.Debug {
				log.Printf("[debug] exec pid=%d ppid=%d start_ns=%d comm=%s exe=%q cmdline=%q cwd=%q", e.PID, e.PPID, e.StartNS, e.Comm, e.ExePath, e.Cmdline, e.Cwd)
			}
			emit(e)

		case evtExit:
			counts.exit++
			e := runschema.Event{
				Kind:     "exit",
				TS:       nowNano,
				PID:      ev.PID,
				PPID:     ev.PPID,
				Comm:     comm,
				StartNS:  ev.StartNS,
				StepName: stepName,
			}
			if opts.Debug {
				log.Printf("[debug] exit pid=%d ppid=%d start_ns=%d comm=%s", e.PID, e.PPID, e.StartNS, e.Comm)
			}
			emit(e)

		case evtOpen:
			counts.open++
			path := cString(ev.Path[:])
			canary := IsCanaryPath(path, opts.CanaryPaths)
			e := runschema.Event{
				Kind:     "open",
				TS:       nowNano,
				PID:      ev.PID,
				PPID:     ev.PPID,
				Comm:     comm,
				Path:     path,
				StartNS:  ev.StartNS,
				StepName: stepName,
				Canary:   canary,
			}
			if opts.Debug {
				log.Printf("[debug] open pid=%d start_ns=%d comm=%s canary=%v path=%q", e.PID, e.StartNS, e.Comm, e.Canary, e.Path)
			}
			emit(e)

		case evtConnect:
			counts.connect++
			dest := formatDest(ev.Family, ev.Daddr, ev.Dport)
			e := runschema.Event{
				Kind:       "connect",
				TS:         nowNano,
				PID:        ev.PID,
				PPID:       ev.PPID,
				Comm:       comm,
				Dest:       dest,
				Source:     formatAddr(ev.Family, ev.Saddr),
				SourcePort: binary.BigEndian.Uint16(ev.Sport[:]),
				DestPort:   binary.BigEndian.Uint16(ev.Dport[:]),
				StartNS:    ev.StartNS,
				StepName:   stepName,
			}
			if opts.Debug {
				log.Printf("[debug] connect pid=%d start_ns=%d comm=%s dest=%s", e.PID, e.StartNS, e.Comm, e.Dest)
			}
			emit(e)
		}
	}

	<-doneReader
	close(stopHeartbeat)
	<-heartbeatDone
	if opts.HeartbeatPath != "" {
		if writeHeartbeat(opts.HeartbeatPath) {
			heartbeatOK.Store(true)
		}
	}
	close(stopDNS)
	dnsCount := <-dnsDone
	close(stopSNI)
	sniCount := <-sniDone
	close(stopEnforce)
	enforceCount := <-enforceDone
	if enforce != nil {
		enforce.Close()
	}

	// Per-(pid, destination) byte totals, emitted once at shutdown.
	if probes == "all" || probes == "send" {
		var k flowKey
		var sent uint64
		nowNano := time.Now().UnixNano()
		iter := objs.SendBytes.Iterate()
		for iter.Next(&k, &sent) {
			if k.PID == selfPID {
				continue
			}
			counts.send++
			e := runschema.Event{
				Kind:      "send",
				TS:        nowNano,
				PID:       k.PID,
				Dest:      formatDest(k.Family, k.Daddr, k.Dport),
				BytesSent: sent,
			}
			if opts.Debug {
				log.Printf("[debug] send pid=%d dest=%s bytes=%d", e.PID, e.Dest, e.BytesSent)
			}
			emit(e)
		}
		if err := iter.Err(); err != nil {
			log.Printf("send_bytes map iteration error: %v", err)
		}
	}

	mapOverflows := map[string]uint64{}
	var ringBufferDrops uint64
	if objs.DropStats != nil {
		slots := []struct {
			key  uint32
			name string
		}{
			{0, "ringbuf_drop"},
			{1, "pending_opens_full"},
			{2, "connect_socks_full"},
			{3, "send_socks_full"},
			{4, "send_bytes_full"},
		}
		for _, s := range slots {
			var val uint64
			k := s.key
			if err := objs.DropStats.Lookup(&k, &val); err == nil {
				mapOverflows[s.name] = val
				if s.key == 0 {
					ringBufferDrops = val
				}
			}
		}
	}
	var enforceRingBufferDrops uint64
	if enforce != nil && enforce.objs.EnforceDropStats != nil {
		var key uint32 = 0
		_ = enforce.objs.EnforceDropStats.Lookup(&key, &enforceRingBufferDrops)
	}

	var fileSize int64
	if outFile != nil {
		_ = outFile.Sync()
		if fi, err := outFile.Stat(); err == nil {
			fileSize = fi.Size()
		}
	}

	elapsed := time.Since(startTime)
	log.Printf("BuildLens agent: finished in %s. Events: %d exec, %d exit, %d open, %d connect, %d send flows (probe drops: %d, audit drops: %d)",
		elapsed, counts.exec, counts.exit, counts.open, counts.connect, counts.send, ringBufferDrops, enforceRingBufferDrops)

	// Write shutdown marker
	_ = writeFilePrivate(donePath, []byte("done\n"))

	if opts.StatsOut != "" {
		cpuTime, _ := ReadProcessCPUTimeMs(os.Getpid())
		st := AgentStats{
			RuntimeMS:              elapsed.Milliseconds(),
			EventsTotal:            int(counts.exec+counts.exit+counts.open+counts.connect+counts.send) + dnsCount + sniCount + enforceCount,
			RingBufferDrops:        ringBufferDrops,
			EnforceRingBufferDrops: enforceRingBufferDrops,
			FileSize:               fileSize,
			AgentCPUTimeMS:         cpuTime,
			RingbufBytes:           RingbufSizeBytes,
			MapOverflows:           mapOverflows,
			ProbesAttached:         probesAttached,
			LSMBpf:                 lsmBpf,
			KnownBlindSpots:        knownBlindSpots,
			KernelVersion:          kernelVersion,
			HeartbeatVerified:      heartbeatOK.Load(),
			Counts: map[string]int{
				"exec":       int(counts.exec),
				"exit":       int(counts.exit),
				"open":       int(counts.open),
				"connect":    int(counts.connect),
				"send":       int(counts.send),
				"dns":        dnsCount,
				"sni":        sniCount,
				"wouldblock": enforceCount,
			},
		}
		if b, err := json.MarshalIndent(st, "", "  "); err == nil {
			_ = writeFilePrivate(opts.StatsOut, b)
		}
	}

	return nil
}

func readLSMBpf() bool {
	b, err := os.ReadFile("/sys/kernel/security/lsm")
	if err != nil {
		return false
	}
	return HasLSMBpf(string(b))
}

func writeHeartbeat(path string) bool {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		_ = mkdirPrivate(dir)
	}
	data := []byte(fmt.Sprintf("%d\n", time.Now().UnixNano()))
	tmp := path + ".tmp"
	if err := writeFilePrivate(tmp, data); err != nil {
		return false
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return writeFilePrivate(path, data) == nil
	}
	return true
}

// mkdirPrivate creates dir with mode 0o700 only if it does not yet exist, and
// hands ownership to SUDO_UID:SUDO_GID when run under sudo. Pre-existing
// directories (such as /tmp) are never chowned or chmodded.
func mkdirPrivate(dir string) error {
	if _, err := os.Stat(dir); err == nil {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	chownPathToSudoCaller(dir)
	return nil
}

// writeFilePrivate creates/truncates path with mode 0o600 and transfers
// ownership to SUDO_UID:SUDO_GID when invoked via sudo so non-root post/score
// steps can read the artifact while other local users cannot.
func writeFilePrivate(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	chownFileToSudoCaller(f)
	_, writeErr := f.Write(data)
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}

func chownFileToSudoCaller(f *os.File) {
	if os.Geteuid() != 0 {
		return
	}
	if uid, gid, ok := ParseSudoOwner(os.Getenv("SUDO_UID"), os.Getenv("SUDO_GID")); ok {
		_ = f.Chown(uid, gid)
	}
}

func chownPathToSudoCaller(path string) {
	if os.Geteuid() != 0 {
		return
	}
	if uid, gid, ok := ParseSudoOwner(os.Getenv("SUDO_UID"), os.Getenv("SUDO_GID")); ok {
		_ = os.Chown(path, uid, gid)
	}
}

const afInet6 = 10

func formatDest(family uint8, daddr [16]byte, dport [2]byte) string {
	ip := net.IP(daddr[:4])
	if family == afInet6 {
		ip = net.IP(daddr[:])
	}
	return net.JoinHostPort(ip.String(), fmt.Sprint(binary.BigEndian.Uint16(dport[:])))
}

func formatAddr(family uint8, addr [16]byte) string {
	ip := net.IP(addr[:4])
	if family == afInet6 {
		ip = net.IP(addr[:])
	}
	return ip.String()
}

func cString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}
