//go:build linux

package main

import (
	"context"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// linux ssh platform surface (phase 3.5). the agent's real ssh
// target is windows (the Lenovo); linux exists so the grant
// lifecycle, session kill, and log polling are testable end to
// end on the vm. fixed argv everywhere: journalctl for the
// session log, /proc for session processes. user/fingerprint
// never enter an argv.
//
// session shape on linux openssh: the listener runs as root;
// after authentication the session sshd runs as the login user
// with cmdline "sshd: <user>@...". killing those pids ends the
// user's sessions. attribution to a specific grant is by key
// fingerprint in the journal connect lines; the kill itself is
// all of the user's sshd sessions, break-glass included, and
// the audit says so plainly (spec section 5).

// sshProcRoot is a test seam for the /proc scan.
var sshProcRoot = "/proc"

func platformSSHDPaths() []string {
	return []string{"/usr/sbin/sshd", "/usr/bin/sshd", "/etc/ssh/sshd_config"}
}

func platformKillSSHSessions(username, fingerprint string) (sshKillResult, error) {
	result := sshKillResult{
		Attribution: "unattributed-all-user-sshd-sessions",
		Note: fmt.Sprintf("killed all sshd session processes for %s (journal attributes connects by fingerprint %s but maps no session pid; break-glass sessions included)",
			username, fingerprint),
	}
	pids, err := linuxSSHSessionPIDs(username)
	if err != nil {
		return result, err
	}
	var failures []string
	for _, pid := range pids {
		if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
			failures = append(failures, fmt.Sprintf("pid %d: %v", pid, err))
			continue
		}
		result.KilledPIDs = append(result.KilledPIDs, pid)
	}
	if len(result.KilledPIDs) == 0 && len(failures) == 0 {
		result.Note += "; no live sshd session processes found"
	}
	if len(failures) > 0 {
		return result, fmt.Errorf("kill failures: %s", strings.Join(failures, "; "))
	}
	return result, nil
}

// linuxSSHSessionPIDs scans /proc for session sshd processes of
// the user: process name sshd, real uid equal to the user's uid
// (the root listener and privsep monitor never match), or a
// cmdline naming the user session. never returns pid 1 or self.
func linuxSSHSessionPIDs(username string) ([]int, error) {
	u, err := user.Lookup(username)
	if err != nil {
		return nil, fmt.Errorf("lookup ssh user %q: %w", username, err)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return nil, fmt.Errorf("ssh user %q uid %q does not parse", username, u.Uid)
	}
	entries, err := os.ReadDir(sshProcRoot)
	if err != nil {
		return nil, fmt.Errorf("scan %s: %w", sshProcRoot, err)
	}
	var pids []int
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 1 || pid == os.Getpid() {
			continue
		}
		status, err := os.ReadFile(filepath.Join(sshProcRoot, entry.Name(), "status"))
		if err != nil {
			continue // process exited mid-scan; normal
		}
		name, realUID := "", -1
		for _, line := range strings.Split(string(status), "\n") {
			if strings.HasPrefix(line, "Name:") {
				name = strings.TrimSpace(strings.TrimPrefix(line, "Name:"))
			}
			if strings.HasPrefix(line, "Uid:") {
				fields := strings.Fields(strings.TrimPrefix(line, "Uid:"))
				if len(fields) > 0 {
					realUID, _ = strconv.Atoi(fields[0])
				}
			}
		}
		if name != "sshd" {
			continue
		}
		cmdline := ""
		if data, err := os.ReadFile(filepath.Join(sshProcRoot, entry.Name(), "cmdline")); err == nil {
			cmdline = strings.ReplaceAll(string(data), "\x00", " ")
		}
		sessionForUser := strings.HasPrefix(cmdline, "sshd: "+username+"@") ||
			strings.HasPrefix(cmdline, "sshd: "+username+" ")
		if realUID == uid || sessionForUser {
			pids = append(pids, pid)
		}
	}
	return pids, nil
}

// platformSSHLogEvents reads the systemd journal for the ssh
// units since issuance. journalctl fixed argv; the since value
// is a generated timestamp. journal access may refuse for the
// service account; that surfaces as a poll error, audited once
// per state upstream, never as a grant failure.
func platformSSHLogEvents(g *sshGrant, since time.Time) ([]sshLogEvent, error) {
	out, err := runFixed(context.Background(), 15*time.Second, "journalctl",
		"-u", "ssh", "-u", "sshd", "--no-pager", "-o", "short-iso",
		"--since", since.In(time.Local).Format("2006-01-02 15:04:05"))
	if err != nil {
		return nil, fmt.Errorf("journalctl ssh units: %w", err)
	}
	return parseJournalSSHText(string(out)), nil
}

// parseJournalSSHText parses journalctl short-iso lines:
// "2026-12-18T12:00:00-0600 host sshd[123]: Accepted publickey
// for oz from 100.64.1.2 port 51234 ssh2: ED25519 SHA256:...".
// the message after "sshd[pid]:" goes to the shared parser.
func parseJournalSSHText(text string) []sshLogEvent {
	var events []sshLogEvent
	for _, line := range strings.Split(text, "\n") {
		idx := strings.Index(line, "sshd[")
		if idx < 0 {
			continue
		}
		colon := strings.Index(line[idx:], "]: ")
		if colon < 0 {
			continue
		}
		msg := line[idx+colon+3:]
		at := time.Now()
		if fields := strings.Fields(line); len(fields) > 0 {
			if parsed, err := time.Parse("2006-01-02T15:04:05-0700", fields[0]); err == nil {
				at = parsed
			}
		}
		if ev, ok := parseSSHLogLine(msg, at); ok {
			events = append(events, ev)
		}
	}
	return events
}

func platformApplyTrustedACL(path string) error { return nil }

// platformKillSSHSessionsByPorts kills only sshd session
// processes holding an established tcp connection whose remote
// port is in ports (the source ports of connects attributed to
// the grant's fingerprint in the journal). mapping: /proc/net/
// tcp{,6} remote port -> socket inode -> /proc/<pid>/fd symlink
// -> pid, intersected with the user's sshd session pids so a
// reused port held by some other process is never killed.
// sessions that cannot be attributed this way are left running.
func platformKillSSHSessionsByPorts(username, fingerprint string, ports []int) (sshKillResult, error) {
	result := sshKillResult{
		Attribution: "fingerprint-port-matched",
		Note: fmt.Sprintf("killed sshd sessions attributed to key %s by source port %v; unattributed sessions left running",
			fingerprint, ports),
	}
	wantPort := map[int]bool{}
	for _, port := range ports {
		wantPort[port] = true
	}
	inodes := map[string]bool{}
	for _, table := range []string{"net/tcp", "net/tcp6"} {
		data, err := os.ReadFile(filepath.Join(sshProcRoot, table))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n")[1:] {
			fields := strings.Fields(line)
			if len(fields) < 10 || fields[3] != "01" { // established
				continue
			}
			rem := fields[2]
			colon := strings.LastIndex(rem, ":")
			if colon < 0 {
				continue
			}
			port, err := strconv.ParseInt(rem[colon+1:], 16, 32)
			if err != nil || !wantPort[int(port)] {
				continue
			}
			inodes[fields[9]] = true
		}
	}
	sessionPIDs, err := linuxSSHSessionPIDs(username)
	if err != nil {
		return result, err
	}
	isSession := map[int]bool{}
	for _, pid := range sessionPIDs {
		isSession[pid] = true
	}
	var failures []string
	for _, pid := range sessionPIDs {
		fdDir := filepath.Join(sshProcRoot, strconv.Itoa(pid), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		matched := false
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil {
				continue
			}
			if strings.HasPrefix(target, "socket:[") && inodes[strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")] {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
			failures = append(failures, fmt.Sprintf("pid %d: %v", pid, err))
			continue
		}
		result.KilledPIDs = append(result.KilledPIDs, pid)
	}
	_ = isSession
	if len(result.KilledPIDs) == 0 && len(failures) == 0 {
		result.Attribution = "unattributed-left-running"
		result.Note = fmt.Sprintf("no live sshd session process matched the ports attributed to key %s; sessions left running", fingerprint)
	}
	if len(failures) > 0 {
		return result, fmt.Errorf("kill failures: %s", strings.Join(failures, "; "))
	}
	return result, nil
}
