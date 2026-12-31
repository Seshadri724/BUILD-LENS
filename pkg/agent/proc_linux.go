//go:build linux

package agent

import (
	"bytes"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

const (
	toolCallIDEnvName = "BUILDLENS_TOOL_CALL_ID"
	maxEnvNames       = 128
	maxToolCallIDLen  = 128
)

// ReadProcessCmdline reads /proc/<pid>/cmdline and reconstructs the command-line string.
func ReadProcessCmdline(pid uint32) string {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return ""
	}
	parts := bytes.Split(b, []byte{0})
	var nonEmp []string
	for _, p := range parts {
		if len(p) > 0 {
			nonEmp = append(nonEmp, string(p))
		}
	}
	return strings.Join(nonEmp, " ")
}

// ReadProcessCwd reads the current working directory link from /proc/<pid>/cwd.
func ReadProcessCwd(pid uint32) string {
	cwd, err := os.Readlink(fmt.Sprintf("/proc/%d/cwd", pid))
	if err != nil {
		return ""
	}
	return cwd
}

// ReadProcessExeMeta resolves /proc/<pid>/exe and reads its device and inode
// so executable identity checks do not trust spoofable comm names alone.
func ReadProcessExeMeta(pid uint32) (exePath string, dev, inode uint64) {
	procExe := fmt.Sprintf("/proc/%d/exe", pid)
	exePath, err := os.Readlink(procExe)
	if err != nil {
		return "", 0, 0
	}
	if fi, err := os.Stat(procExe); err == nil {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && st != nil {
			dev = uint64(st.Dev)
			inode = uint64(st.Ino)
		}
	}
	return exePath, dev, inode
}

// ReadProcessEnvNames returns the environment variable NAMES of a process
// from /proc/<pid>/environ. Values are never materialized: each entry is cut
// at the first '=' and only the name survives. Missing process (already
// exited) reports nothing — capture is best-effort by design.
func ReadProcessEnvNames(pid uint32) []string {
	names, _ := ReadProcessEnvMeta(pid)
	return names
}

// ReadProcessEnvMeta returns environment variable NAMES from /proc/<pid>/environ
// and the non-secret BUILDLENS_TOOL_CALL_ID value when present. Secret values
// are never materialized or returned.
func ReadProcessEnvMeta(pid uint32) (names []string, toolCallID string) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid))
	if err != nil {
		return nil, ""
	}
	for _, entry := range bytes.Split(b, []byte{0}) {
		i := bytes.IndexByte(entry, '=')
		if i <= 0 {
			continue
		}
		name := string(entry[:i])
		if name == toolCallIDEnvName && toolCallID == "" {
			val := strings.TrimSpace(string(entry[i+1:]))
			if len(val) > maxToolCallIDLen {
				val = val[:maxToolCallIDLen]
			}
			toolCallID = val
		}
		if len(names) < maxEnvNames {
			names = append(names, name)
		}
	}
	return names, toolCallID
}

// ReadKernelVersion returns the running kernel release string from
// /proc/sys/kernel/osrelease, or "" when unavailable.
func ReadKernelVersion() string {
	b, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// ReadProcessCPUTimeMs reads user and system CPU ticks for a pid from /proc/<pid>/stat.
func ReadProcessCPUTimeMs(pid int) (int64, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, err
	}

	fields := strings.Fields(string(b))
	if len(fields) < 15 {
		return 0, fmt.Errorf("malformed stat file for pid %d", pid)
	}

	// utime is field 14 (index 13), stime is field 15 (index 14)
	utime, err1 := strconv.ParseInt(fields[13], 10, 64)
	stime, err2 := strconv.ParseInt(fields[14], 10, 64)
	if err1 != nil || err2 != nil {
		return 0, fmt.Errorf("failed to parse cpu times")
	}

	// Most x86 Linux systems use sysconf(_SC_CLK_TCK) = 100 ticks per second (10ms per tick)
	totalTicks := utime + stime
	return totalTicks * 10, nil
}
