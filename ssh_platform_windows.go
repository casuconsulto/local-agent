//go:build windows

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// windows ssh platform surface (phase 3.5). every external call
// is fixed-argv: wevtutil for the openssh operational log,
// powershell with a fixed script to enumerate sshd session
// processes, taskkill by pid. the caller supplies nothing; user
// and fingerprint never enter an argv or script string (the
// fingerprint is matched agent-side against parsed log lines).
//
// session shape on windows openssh: the sshd service (listener,
// SYSTEM, parent services.exe) spawns one sshd.exe per connection
// (also SYSTEM; the shell runs as the user beneath it). a session
// process is therefore an sshd.exe whose parent is also sshd.exe.
// killing those trees ends every session, break-glass included:
// per-session attribution to a grant is by key fingerprint in the
// operational log, which names user/source/port but carries no
// reliable session pid mapping, so the kill is blunt and the
// audit says so plainly (spec section 5 names this bluntness so
// it is never a surprise mid-incident).

func platformSSHDPaths() []string {
	var paths []string
	if root := os.Getenv("SystemRoot"); root != "" {
		paths = append(paths, filepath.Join(root, "System32", "OpenSSH", "sshd.exe"))
	}
	if pd := os.Getenv("ProgramData"); pd != "" {
		paths = append(paths, filepath.Join(pd, "ssh", "sshd_config"))
	}
	return paths
}

// platformKillSSHSessions terminates every sshd session process
// tree. user/fingerprint are audit context here, not selectors:
// see the attribution note above.
func platformKillSSHSessions(user, fingerprint string) (sshKillResult, error) {
	result := sshKillResult{
		Attribution: "unattributed-all-user-sshd-sessions",
		Note: fmt.Sprintf("killed all sshd session processes for %s (windows openssh log attributes connects by fingerprint %s but maps no session pid; break-glass sessions included)",
			user, fingerprint),
	}
	out, err := powershell(context.Background(),
		`$all=Get-CimInstance Win32_Process -Filter "Name='sshd.exe'"; $ids=@{}; foreach($p in $all){$ids[[int]$p.ProcessId]=$true}; foreach($p in $all){ if($ids.ContainsKey([int]$p.ParentProcessId)){ [int]$p.ProcessId } }`)
	if err != nil {
		return result, fmt.Errorf("enumerate sshd session processes: %w", err)
	}
	taskkill := "taskkill.exe"
	if root := os.Getenv("SystemRoot"); root != "" {
		taskkill = filepath.Join(root, "System32", "taskkill.exe")
	}
	var failures []string
	for _, line := range strings.Split(string(out), "\n") {
		pid, err := strconv.Atoi(strings.TrimSpace(line))
		if err != nil || pid <= 0 {
			continue
		}
		if _, err := runFixed(context.Background(), 15*time.Second, taskkill, "/PID", strconv.Itoa(pid), "/T", "/F"); err != nil {
			failures = append(failures, fmt.Sprintf("pid %d: %v", pid, err))
			continue
		}
		result.KilledPIDs = append(result.KilledPIDs, pid)
	}
	if len(result.KilledPIDs) == 0 && len(failures) == 0 {
		result.Note += "; no live sshd session processes found"
	}
	if len(failures) > 0 {
		return result, fmt.Errorf("taskkill failures: %s", strings.Join(failures, "; "))
	}
	return result, nil
}

// platformSSHLogEvents reads the OpenSSH/Operational event log
// since the grant was issued, newest first, capped. wevtutil
// fixed argv; the only variable is the generated timestamp in
// the xpath query. /f:text blocks carry Date:/Description: lines;
// the description is the openssh message the shared parser reads.
func platformSSHLogEvents(g *sshGrant, since time.Time) ([]sshLogEvent, error) {
	wevtutil := "wevtutil.exe"
	if root := os.Getenv("SystemRoot"); root != "" {
		wevtutil = filepath.Join(root, "System32", "wevtutil.exe")
	}
	query := fmt.Sprintf("*[System[TimeCreated[@SystemTime>='%s']]]",
		since.UTC().Format("2006-01-02T15:04:05.000Z"))
	out, err := runFixed(context.Background(), 15*time.Second, wevtutil,
		"qe", "OpenSSH/Operational", "/q:"+query, "/f:text", "/c:256", "/rd:true")
	if err != nil {
		return nil, fmt.Errorf("wevtutil OpenSSH/Operational: %w", err)
	}
	return parseWevtutilText(string(out)), nil
}

// platformApplyTrustedACL strips inheritance and grants only SYSTEM
// + Administrators on the trusted file. the sync tmp+rename inherits
// ProgramData\\ssh acl (Authenticated Users RX), which sshd
// StrictModes refuses (device-proven 2026-12-21); installer-set acl
// does not survive the rename, so sync reapplies on every write.
func platformApplyTrustedACL(path string) error {
	icacls := "icacls.exe"
	if root := os.Getenv("SystemRoot"); root != "" {
		icacls = filepath.Join(root, "System32", "icacls.exe")
	}
	_, err := runFixed(context.Background(), 15*time.Second, icacls, path,
		"/inheritance:r", "/grant:r", "SYSTEM:F", "Administrators:F")
	if err != nil {
		return fmt.Errorf("icacls trusted file: %w", err)
	}
	return nil
}

// platformKillSSHSessionsByPorts kills only sshd session
// processes owning an established tcp connection whose remote
// port is in ports (source ports of connects attributed to the
// grant's fingerprint in the OpenSSH/Operational log).
// Get-NetTCPConnection maps remote port -> owning pid; the pid
// must also be an sshd session process (parent is sshd.exe) so
// a reused port held by another process is never killed.
// ports are validated ints generated agent-side, never caller
// strings, before they enter the fixed script.
func platformKillSSHSessionsByPorts(user, fingerprint string, ports []int) (sshKillResult, error) {
	result := sshKillResult{
		Attribution: "fingerprint-port-matched",
		Note: fmt.Sprintf("killed sshd sessions attributed to key %s by source port %v; unattributed sessions left running",
			fingerprint, ports),
	}
	portList := make([]string, 0, len(ports))
	for _, port := range ports {
		if port < 1 || port > 65535 {
			continue
		}
		portList = append(portList, strconv.Itoa(port))
	}
	if len(portList) == 0 {
		result.Attribution = "unattributed-left-running"
		result.Note = "no valid attributed source ports; sessions left running"
		return result, nil
	}
	script := `$ports=@(` + strings.Join(portList, ",") + `); ` +
		`$all=Get-CimInstance Win32_Process -Filter "Name='sshd.exe'"; $ids=@{}; foreach($p in $all){$ids[[int]$p.ProcessId]=$true}; ` +
		`$sessions=@{}; foreach($p in $all){ if($ids.ContainsKey([int]$p.ParentProcessId)){ $sessions[[int]$p.ProcessId]=$true } }; ` +
		`Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Where-Object { $ports -contains $_.RemotePort } | ForEach-Object { if($sessions.ContainsKey([int]$_.OwningProcess)){ [int]$_.OwningProcess } }`
	out, err := powershell(context.Background(), script)
	if err != nil {
		return result, fmt.Errorf("enumerate sshd sessions by port: %w", err)
	}
	taskkill := "taskkill.exe"
	if root := os.Getenv("SystemRoot"); root != "" {
		taskkill = filepath.Join(root, "System32", "taskkill.exe")
	}
	seen := map[int]bool{}
	var failures []string
	for _, line := range strings.Split(string(out), "\n") {
		pid, err := strconv.Atoi(strings.TrimSpace(line))
		if err != nil || pid <= 0 || seen[pid] {
			continue
		}
		seen[pid] = true
		if _, err := runFixed(context.Background(), 15*time.Second, taskkill, "/PID", strconv.Itoa(pid), "/T", "/F"); err != nil {
			failures = append(failures, fmt.Sprintf("pid %d: %v", pid, err))
			continue
		}
		result.KilledPIDs = append(result.KilledPIDs, pid)
	}
	if len(result.KilledPIDs) == 0 && len(failures) == 0 {
		result.Attribution = "unattributed-left-running"
		result.Note = fmt.Sprintf("no live sshd session process matched the ports attributed to key %s; sessions left running", fingerprint)
	}
	if len(failures) > 0 {
		return result, fmt.Errorf("taskkill failures: %s", strings.Join(failures, "; "))
	}
	return result, nil
}
