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
