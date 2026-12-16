package main

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// update apply path (spec section 4, phase 2b.2): download, verify,
// stage, swap, restart under a detached helper's supervision, roll
// back if the new binary does not prove health inside the window.
//
// windows mechanics: a running exe cannot be overwritten or deleted
// but can be renamed, so the agent renames itself aside, renames the
// staged exe into place, and exits nonzero; the service failure
// actions (restart/5s/15s/60s, set by install.ps1) start the new
// binary. the helper never calls the service control manager — the
// virtual service account has no scm rights and granting them would
// widen the account for one restart. the helper supervises: it
// completes or undoes a half-finished swap, polls the boot-ok marker
// / healthz, and on timeout swaps the old exe back and kills the
// new pid so the failure-action restart brings the old binary up.
//
// linux/dev mode ("exec"): the helper waits for the old pid to exit,
// swaps, execs the new binary with the recorded serve args, and
// rolls back the same way. this is the mode the vm harness proves;
// the windows rename+scm path is proven by the Lenovo drill.
//
// the helper writes only marker files and its own log, never the
// audit chain: two processes appending to a hash chain without a
// cross-process lock is how chains corrupt. the agent audits
// boot-ok itself and audits the helper's result marker once, on
// boot or on the next grant_status.

const (
	updatePendingFile  = "pending-update.json"
	updateBootAttempt  = "boot-attempt.json"
	updateBootOKFile   = "boot-ok.json"
	updateResultFile   = "last-update.json"
	updateHelperLog    = "helper.log"
	updateOldPIDWait   = 60 * time.Second
	updateRollbackWait = 60 * time.Second
)

// updateRedirectHosts is the download redirect allowlist: github
// release downloads redirect from github.com to a signed asset host;
// anything else refuses mid-download.
var updateRedirectHosts = map[string]bool{
	"github.com":                           true,
	"objects.githubusercontent.com":        true,
	"release-assets.githubusercontent.com": true,
}

// zip entries the release may contain. the zip is slim by contract
// (exe + installer + readme); only the exe is extracted. anything
// else — spec, fixtures, a second exe, a script — refuses the whole
// zip, because oz signed hashes for a known shape, not a bundle.
var updateZipAllowedEntries = map[string]bool{
	"local-agent/":                true,
	"local-agent/local-agent.exe": true,
	"local-agent/install.ps1":     true,
	"local-agent/README.md":       true,
	"install.ps1":                 true,
	"README.md":                   true,
}

const updateZipExeEntry = "local-agent/local-agent.exe"
const updateZipMaxEntries = 8

type updatePendingMarker struct {
	RequestID           string   `json:"request_id"`
	FromVersion         string   `json:"from_version"`
	ToVersion           string   `json:"to_version"`
	ZipSHA256           string   `json:"zip_sha256"`
	ExeSHA256           string   `json:"exe_sha256"`
	CanonicalHash       string   `json:"canonical_hash"`
	ExePath             string   `json:"exe_path"`
	StagedPath          string   `json:"staged_path"`
	OldPath             string   `json:"old_path"`
	PreviousPath        string   `json:"previous_path"`
	FailedPath          string   `json:"failed_path"`
	UpdatesDir          string   `json:"updates_dir"`
	Port                int      `json:"port"`
	RestartMode         string   `json:"restart_mode"` // scm | exec
	ServeArgs           []string `json:"serve_args"`
	OldPID              int      `json:"old_pid"`
	State               string   `json:"state"` // staged | swapped | failed
	HealthWindowSeconds int      `json:"health_window_seconds"`
	StartedAt           string   `json:"started_at"`
}

type updateBootMarker struct {
	RequestID string `json:"request_id"`
	Version   string `json:"version"`
	PID       int    `json:"pid"`
	At        string `json:"at"`
}

type updateResultMarker struct {
	RequestID   string `json:"request_id"`
	Status      string `json:"status"` // applied | rolled_back | failed
	FromVersion string `json:"from_version"`
	ToVersion   string `json:"to_version"`
	Detail      string `json:"detail,omitempty"`
	Health      string `json:"health,omitempty"`
	At          string `json:"at"`
	Audited     bool   `json:"audited,omitempty"`
}

func (a *agent) updatesDir() string {
	return filepath.Join(a.cfg.configDir, "updates")
}

func writeJSONAtomic(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func readJSONFile(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

// updateMarkerStatus answers grant_status from the marker files for
// an update request whose in-memory outcome is gone (the swap
// restarted the process) or superseded. nil = no marker knows it.
func (a *agent) updateMarkerStatus(requestID string) map[string]any {
	dir := a.updatesDir()
	var result updateResultMarker
	if err := readJSONFile(filepath.Join(dir, updateResultFile), &result); err == nil && result.RequestID == requestID {
		status := result.Status
		if status == "failed" {
			status = "update_failed"
		}
		out := map[string]any{
			"status": status, "kind": "update", "request_id": requestID,
			"version": result.ToVersion, "current_version": a.currentVersion,
			"at": result.At,
		}
		if result.Detail != "" {
			out["detail"] = result.Detail
		}
		if result.Health != "" {
			out["health"] = result.Health
		}
		return out
	}
	var bootOK updateBootMarker
	if err := readJSONFile(filepath.Join(dir, updateBootOKFile), &bootOK); err == nil && bootOK.RequestID == requestID {
		return map[string]any{
			"status": "applied", "kind": "update", "request_id": requestID,
			"version": bootOK.Version, "current_version": a.currentVersion,
			"detail": "boot-ok marker written by the new binary", "at": bootOK.At,
		}
	}
	var pending updatePendingMarker
	if err := readJSONFile(filepath.Join(dir, updatePendingFile), &pending); err == nil && pending.RequestID == requestID {
		return map[string]any{
			"status": "approved", "kind": "update", "request_id": requestID,
			"version": pending.ToVersion, "current_version": a.currentVersion,
			"detail": "applying (" + pending.State + ")", "at": pending.StartedAt,
		}
	}
	return nil
}

// auditUpdateResultOnce records the helper's result marker in the
// audit chain exactly once. called on boot and from grant_status;
// the marker's audited flag is the cross-restart memory.
func (a *agent) auditUpdateResultOnce() {
	path := filepath.Join(a.updatesDir(), updateResultFile)
	var result updateResultMarker
	if err := readJSONFile(path, &result); err != nil || result.Audited {
		return
	}
	event := "update_" + result.Status // update_applied | update_rolled_back | update_failed
	if err := a.audit.append(auditEntry{
		Event: event, Caller: "local-agent", Result: "ok",
		Reason: fmt.Sprintf("update %s -> %s %s: %s", result.FromVersion, result.ToVersion, result.Status, result.Detail),
		Args: map[string]any{
			"request_id": result.RequestID, "from_version": result.FromVersion,
			"to_version": result.ToVersion, "health": result.Health,
		},
	}); err != nil {
		return // retry next boot/status; never lose the marker
	}
	result.Audited = true
	writeJSONAtomic(path, &result)
}

// noteUpdateBoot runs at serve time: if an update swap is in flight,
// record the boot attempt (pid for the helper's rollback kill) and,
// when this binary is the update target, the boot-ok marker plus
// audit entry the helper is waiting for.
func (a *agent) noteUpdateBoot() {
	dir := a.updatesDir()
	var pending updatePendingMarker
	if err := readJSONFile(filepath.Join(dir, updatePendingFile), &pending); err == nil {
		attempt := updateBootMarker{
			RequestID: pending.RequestID, Version: a.currentVersion,
			PID: os.Getpid(), At: time.Now().UTC().Format(time.RFC3339),
		}
		writeJSONAtomic(filepath.Join(dir, updateBootAttempt), &attempt)
		if pending.ToVersion == a.currentVersion {
			writeJSONAtomic(filepath.Join(dir, updateBootOKFile), &attempt)
			a.audit.append(auditEntry{
				Event: "update_boot_ok", Caller: "local-agent", Result: "ok",
				Reason: fmt.Sprintf("updated binary %s booted and listening (was %s)", a.currentVersion, pending.FromVersion),
				Args: map[string]any{
					"request_id": pending.RequestID, "from_version": pending.FromVersion,
					"to_version": pending.ToVersion, "canonical_hash": pending.CanonicalHash,
				},
			})
		} else if pending.FromVersion == a.currentVersion {
			a.audit.append(auditEntry{
				Event: "update_boot_previous", Caller: "local-agent", Result: "ok",
				Reason: fmt.Sprintf("previous binary %s booted while update to %s was in flight (rollback or restart)", a.currentVersion, pending.ToVersion),
				Args:   map[string]any{"request_id": pending.RequestID, "to_version": pending.ToVersion},
			})
		}
	}
	a.auditUpdateResultOnce()
}

// cappedHashWriter counts and hashes a stream, refusing past the cap
// so an oversize download/extraction aborts instead of filling disk.
type cappedHashWriter struct {
	w     io.Writer
	h     interface{ Write([]byte) (int, error) }
	n     int64
	limit int64
}

func (c *cappedHashWriter) Write(p []byte) (int, error) {
	if c.n+int64(len(p)) > c.limit {
		return 0, fmt.Errorf("size cap exceeded (%d bytes)", c.limit)
	}
	n, err := c.w.Write(p)
	c.n += int64(n)
	c.h.Write(p[:n])
	return n, err
}

// fetchUpdateZipHTTPS is the production downloader: https only,
// redirects only within github release hosts, size-capped by the
// caller's writer and rechecked here against content-length.
func fetchUpdateZipHTTPS(ctx context.Context, rawURL string, w io.Writer) (int64, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Host != "github.com" || u.User != nil {
		return 0, fmt.Errorf("update download url %q is not the pinned https github release shape", rawURL)
	}
	client := &http.Client{
		Timeout: updateDownloadLimit,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("update download: too many redirects")
			}
			return validateUpdateRedirect(req.URL)
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "local-agent/"+version+" self-update")
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("update download: github http %d", resp.StatusCode)
	}
	if resp.ContentLength > updateZipMaxBytes {
		return 0, fmt.Errorf("update zip is %d bytes, cap is %d", resp.ContentLength, updateZipMaxBytes)
	}
	return io.Copy(w, io.LimitReader(resp.Body, updateZipMaxBytes+1))
}

func validateUpdateRedirect(u *url.URL) error {
	if u.Scheme != "https" {
		return fmt.Errorf("update download redirect to non-https %q refused", u.Redacted())
	}
	if u.User != nil {
		return errors.New("update download redirect carries credentials; refused")
	}
	if !updateRedirectHosts[u.Host] {
		return fmt.Errorf("update download redirect to host %q refused (allowlist: github release hosts only)", u.Host)
	}
	return nil
}

// extractUpdateExe validates the zip shape and extracts only the
// exe, returning its sha256. any unexpected entry refuses the whole
// zip before a byte is extracted.
func extractUpdateExe(zipPath, destPath string) (string, error) {
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return "", fmt.Errorf("open update zip: %w", err)
	}
	defer r.Close()
	if len(r.File) > updateZipMaxEntries {
		return "", fmt.Errorf("update zip has %d entries, cap is %d", len(r.File), updateZipMaxEntries)
	}
	seen := map[string]bool{}
	var exeEntry *zip.File
	for _, f := range r.File {
		name := f.Name
		if strings.Contains(name, "\\") || strings.HasPrefix(name, "/") ||
			strings.Contains(name, ":") || hasDotDotSegment(name) {
			return "", fmt.Errorf("update zip entry %q is not a safe relative path (zip-slip refused)", name)
		}
		if !updateZipAllowedEntries[name] {
			return "", fmt.Errorf("update zip entry %q is not in the expected set (exe + install.ps1 + README.md); refusing the whole zip", name)
		}
		if seen[name] {
			return "", fmt.Errorf("update zip entry %q appears twice", name)
		}
		seen[name] = true
		if f.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("update zip entry %q is a symlink; refused", name)
		}
		if name == updateZipExeEntry {
			exeEntry = f
		} else if !strings.HasSuffix(name, "/") && !f.Mode().IsRegular() {
			return "", fmt.Errorf("update zip entry %q is not a regular file", name)
		}
	}
	if exeEntry == nil {
		return "", fmt.Errorf("update zip has no %s entry", updateZipExeEntry)
	}
	if exeEntry.UncompressedSize64 > updateExeMaxBytes {
		return "", fmt.Errorf("update exe is %d bytes uncompressed, cap is %d", exeEntry.UncompressedSize64, updateExeMaxBytes)
	}
	rc, err := exeEntry.Open()
	if err != nil {
		return "", fmt.Errorf("open exe entry: %w", err)
	}
	defer rc.Close()
	out, err := os.OpenFile(destPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	cw := &cappedHashWriter{w: out, h: h, limit: updateExeMaxBytes}
	if _, err := io.Copy(cw, rc); err != nil {
		out.Close()
		os.Remove(destPath)
		return "", fmt.Errorf("extract exe: %w", err)
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return "", err
	}
	if err := out.Close(); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func hasDotDotSegment(name string) bool {
	for _, seg := range strings.Split(name, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func copyFileSync(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// renameOrCopy renames, falling back to copy+remove across volumes
// (staging lives in the config dir; the exe dir is the same dir in
// the installer layout, but a dev layout may differ).
func renameOrCopy(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	if err := copyFileSync(src, dst, 0o755); err != nil {
		return err
	}
	return os.Remove(src)
}

// swapExeFiles is the rename pair: current exe aside to oldPath,
// staged exe into place. on failure it restores the old exe if it
// moved, so the install dir never sits without a binary.
func swapExeFiles(exePath, oldPath, stagedPath string) error {
	os.Remove(oldPath) // stale .old from a previous update; not running
	if err := os.Rename(exePath, oldPath); err != nil {
		return fmt.Errorf("rename running exe aside: %w", err)
	}
	if err := renameOrCopy(stagedPath, exePath); err != nil {
		if rerr := os.Rename(oldPath, exePath); rerr != nil {
			return fmt.Errorf("place staged exe failed (%v) and restoring the old exe failed too (%v); previous copy is in updates/", err, rerr)
		}
		return fmt.Errorf("place staged exe: %w (old exe restored)", err)
	}
	return nil
}

// rollbackExeFiles swaps the failed new exe aside and the old exe
// back into place.
func rollbackExeFiles(exePath, oldPath, failedPath string) error {
	os.Remove(failedPath)
	if err := os.Rename(exePath, failedPath); err != nil {
		return fmt.Errorf("rename failed exe aside: %w", err)
	}
	if err := os.Rename(oldPath, exePath); err != nil {
		return fmt.Errorf("restore old exe: %w", err)
	}
	return nil
}

func (a *agent) resolveExePath() (string, error) {
	if a.exePath != "" {
		return a.exePath, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	return exe, nil
}

func (a *agent) updateRestartMode() string {
	if a.restartMode != "" {
		return a.restartMode
	}
	if runtime.GOOS == "windows" {
		return "scm"
	}
	return "exec"
}

// applyUpdate runs the whole apply for one approved signed update.
// any mismatch: no swap, audited, proposal already burned. success
// ends in process exit (scm: nonzero so failure actions restart the
// new binary; exec: zero, the helper starts it).
func (a *agent) applyUpdate(upd *updateProposal) {
	defer func() {
		if r := recover(); r != nil {
			a.failUpdateApply(upd, fmt.Errorf("apply panic: %v", r))
		}
	}()
	if err := a.audit.append(auditEntry{
		Event: "update_applying", Caller: "local-agent", Result: "ok",
		Reason: upd.summary(),
		Args: map[string]any{
			"request_id": upd.ID, "version": upd.Version, "url": upd.URL,
			"zip_sha256": upd.ZipSHA256, "exe_sha256": upd.ExeSHA256, "rollback": upd.Rollback,
		},
	}); err != nil {
		a.failUpdateApply(upd, errors.New("audit log unwritable; update apply refused (fail closed)"))
		return
	}
	if err := a.applyUpdateInner(upd); err != nil {
		a.failUpdateApply(upd, err)
	}
}

func (a *agent) failUpdateApply(upd *updateProposal, err error) {
	a.audit.append(auditEntry{
		Event: "update_failed", Caller: "local-agent", Result: "error",
		Reason: "update apply failed, running binary untouched: " + err.Error(),
		Args:   map[string]any{"request_id": upd.ID, "version": upd.Version},
	})
	dir := a.updatesDir()
	os.MkdirAll(dir, 0o700)
	writeJSONAtomic(filepath.Join(dir, updateResultFile), &updateResultMarker{
		RequestID: upd.ID, Status: "failed",
		FromVersion: upd.CurrentVersion, ToVersion: upd.Version,
		Detail: err.Error(), At: time.Now().UTC().Format(time.RFC3339),
		Audited: true, // the update_failed audit entry above is the record
	})
	os.Remove(filepath.Join(dir, updatePendingFile))
	s := a.approve
	s.mu.Lock()
	if s.outcome != nil && s.outcome.requestID == upd.ID {
		s.outcome.status = "update_failed"
		s.outcome.detail = err.Error()
		s.outcome.at = time.Now()
	}
	s.mu.Unlock()
}

func (a *agent) applyUpdateInner(upd *updateProposal) error {
	exePath, err := a.resolveExePath()
	if err != nil {
		return fmt.Errorf("resolve exe path: %w", err)
	}
	dir := a.updatesDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create updates dir: %w", err)
	}
	// clear stale markers from any previous update so the helper
	// never reads another request's boot proof.
	os.Remove(filepath.Join(dir, updateBootAttempt))
	os.Remove(filepath.Join(dir, updateBootOKFile))

	zipPath := filepath.Join(dir, "download-"+upd.ID+".zip")
	defer os.Remove(zipPath)
	if err := a.downloadUpdateZip(upd, zipPath); err != nil {
		return err
	}
	stagedPath := filepath.Join(dir, "staged-"+upd.Version+".exe")
	exeHash, err := extractUpdateExe(zipPath, stagedPath+".tmp")
	if err != nil {
		os.Remove(stagedPath + ".tmp")
		return err
	}
	if exeHash != upd.ExeSHA256 {
		os.Remove(stagedPath + ".tmp")
		return fmt.Errorf("exe sha256 mismatch: signed %s, extracted %s; no swap", upd.ExeSHA256, exeHash)
	}
	if err := os.Rename(stagedPath+".tmp", stagedPath); err != nil {
		return fmt.Errorf("stage exe: %w", err)
	}
	previousPath := filepath.Join(dir, "previous-"+upd.CurrentVersion+".exe")
	if err := copyFileSync(exePath, previousPath, 0o755); err != nil {
		return fmt.Errorf("keep previous exe copy: %w", err)
	}
	helperName := "update-helper"
	if runtime.GOOS == "windows" {
		helperName += ".exe"
	}
	helperPath := filepath.Join(dir, helperName)
	if err := copyFileSync(exePath, helperPath, 0o755); err != nil {
		return fmt.Errorf("stage helper exe: %w", err)
	}
	serveArgs := a.serveArgs
	if len(serveArgs) == 0 {
		serveArgs = []string{"serve", "--config", a.cfg.configPath}
	}
	oldPID := a.updatePID
	if oldPID == 0 {
		oldPID = os.Getpid()
	}
	marker := &updatePendingMarker{
		RequestID: upd.ID, FromVersion: upd.CurrentVersion, ToVersion: upd.Version,
		ZipSHA256: upd.ZipSHA256, ExeSHA256: upd.ExeSHA256,
		CanonicalHash: upd.canonicalHash(),
		ExePath:       exePath, StagedPath: stagedPath,
		OldPath:      exePath + ".old-" + upd.CurrentVersion,
		PreviousPath: previousPath,
		FailedPath:   filepath.Join(dir, "failed-"+upd.Version+".exe"),
		UpdatesDir:   dir, Port: a.cfg.Port,
		RestartMode: a.updateRestartMode(), ServeArgs: serveArgs,
		OldPID: oldPID, State: "staged",
		HealthWindowSeconds: int(a.healthWindow.Seconds()),
		StartedAt:           time.Now().UTC().Format(time.RFC3339),
	}
	pendingPath := filepath.Join(dir, updatePendingFile)
	if err := writeJSONAtomic(pendingPath, marker); err != nil {
		return fmt.Errorf("write pending-update marker: %w", err)
	}
	if err := a.audit.append(auditEntry{
		Event: "update_staged", Caller: "local-agent", Result: "ok",
		Reason: fmt.Sprintf("release %s downloaded, zip+exe hashes verified, staged; swapping under helper supervision (%s mode)", upd.Version, marker.RestartMode),
		Args:   map[string]any{"request_id": upd.ID, "version": upd.Version, "restart_mode": marker.RestartMode},
	}); err != nil {
		os.Remove(pendingPath)
		return errors.New("audit log unwritable; update apply refused before swap (fail closed)")
	}
	if err := a.spawnUpdateHelper(helperPath, pendingPath); err != nil {
		os.Remove(pendingPath)
		return fmt.Errorf("spawn update helper: %w (no swap)", err)
	}
	if marker.RestartMode == "scm" {
		if err := swapExeFiles(exePath, marker.OldPath, stagedPath); err != nil {
			marker.State = "failed"
			writeJSONAtomic(pendingPath, marker)
			return err
		}
		marker.State = "swapped"
		writeJSONAtomic(pendingPath, marker)
		a.audit.append(auditEntry{
			Event: "update_swapped", Caller: "local-agent", Result: "ok",
			Reason: fmt.Sprintf("exe swapped %s -> %s; exiting nonzero so service failure actions restart the new binary, helper supervising", upd.CurrentVersion, upd.Version),
			Args:   map[string]any{"request_id": upd.ID, "version": upd.Version},
		})
		a.exitProcess(1)
		return nil
	}
	// exec mode: the helper swaps after this process exits and
	// starts the new binary itself.
	a.audit.append(auditEntry{
		Event: "update_restarting", Caller: "local-agent", Result: "ok",
		Reason: fmt.Sprintf("exiting so the helper can swap %s -> %s and start the new binary", upd.CurrentVersion, upd.Version),
		Args:   map[string]any{"request_id": upd.ID, "version": upd.Version},
	})
	a.exitProcess(0)
	return nil
}

func (a *agent) downloadUpdateZip(upd *updateProposal, zipPath string) error {
	fetch := a.updateFetch
	if fetch == nil {
		fetch = fetchUpdateZipHTTPS
	}
	out, err := os.OpenFile(zipPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	cw := &cappedHashWriter{w: out, h: h, limit: updateZipMaxBytes}
	ctx, cancel := context.WithTimeout(context.Background(), updateDownloadLimit)
	defer cancel()
	if _, err := fetch(ctx, upd.URL, cw); err != nil {
		out.Close()
		return fmt.Errorf("download update zip: %w", err)
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != upd.ZipSHA256 {
		return fmt.Errorf("zip sha256 mismatch: signed %s, downloaded %s; no swap", upd.ZipSHA256, got)
	}
	return nil
}

// spawnUpdateHelper starts the detached helper. seam for tests.
func (a *agent) spawnUpdateHelper(helperPath, pendingPath string) error {
	if a.spawnHelperHook != nil {
		return a.spawnHelperHook(helperPath, pendingPath)
	}
	logPath := filepath.Join(filepath.Dir(pendingPath), updateHelperLog)
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer logFile.Close()
	cmd := exec.Command(helperPath, "update-helper", "--pending", pendingPath)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.Stdin = nil
	detachProcess(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// --- helper ---

type helperLog struct{ path string }

func (l *helperLog) printf(format string, args ...any) {
	line := time.Now().UTC().Format(time.RFC3339) + " " + fmt.Sprintf(format, args...) + "\n"
	fmt.Print(line)
	if f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		f.WriteString(line)
		f.Close()
	}
}

// runUpdateHelper is the detached supervisor. it never touches the
// audit chain (see file header); markers + helper.log are its record,
// and the agent audits the result marker once.
func runUpdateHelper(pendingPath string) error {
	var marker updatePendingMarker
	if err := readJSONFile(pendingPath, &marker); err != nil {
		return fmt.Errorf("read pending marker: %w", err)
	}
	log := &helperLog{path: filepath.Join(marker.UpdatesDir, updateHelperLog)}
	log.printf("helper start: %s -> %s request %s mode %s state %s old_pid %d",
		marker.FromVersion, marker.ToVersion, marker.RequestID, marker.RestartMode, marker.State, marker.OldPID)
	if marker.State == "failed" {
		log.printf("marker state failed; nothing to supervise")
		return nil
	}
	healthWindow := time.Duration(marker.HealthWindowSeconds) * time.Second
	if healthWindow <= 0 {
		healthWindow = updateHealthWindow
	}

	// wait for the old process to go away. in scm mode with the swap
	// already done, a still-running old pid past the grace period is
	// killed: the swap is committed and the new binary must start.
	// in exec mode the agent exits so we can swap; same kill backstop.
	if !waitPIDExit(marker.OldPID, updateOldPIDWait) {
		log.printf("old pid %d still alive after %s; killing it so the update can proceed", marker.OldPID, updateOldPIDWait)
		killPID(marker.OldPID)
		waitPIDExit(marker.OldPID, 15*time.Second)
	}

	var child *exec.Cmd
	if marker.RestartMode == "exec" {
		if marker.State != "swapped" {
			if err := swapExeFiles(marker.ExePath, marker.OldPath, marker.StagedPath); err != nil {
				return helperFail(&marker, log, "swap failed: "+err.Error())
			}
			marker.State = "swapped"
			writeJSONAtomic(pendingPath, &marker)
			log.printf("swapped exe into place")
		}
		var err error
		child, err = startServeProcess(&marker, log)
		if err != nil {
			return helperRollback(&marker, log, pendingPath, nil, "start new binary failed: "+err.Error())
		}
	} else {
		// scm: the agent swapped before exiting, or died mid-swap.
		// complete the rename pair if it is half done; the failure
		// actions restart whatever sits at exe_path.
		if marker.State != "swapped" {
			if _, err := os.Stat(marker.ExePath); os.IsNotExist(err) {
				if _, serr := os.Stat(marker.StagedPath); serr == nil {
					if err := renameOrCopy(marker.StagedPath, marker.ExePath); err != nil {
						return helperRollback(&marker, log, pendingPath, nil, "complete half-finished swap failed: "+err.Error())
					}
					log.printf("completed half-finished swap (agent died mid-swap)")
				} else if _, oerr := os.Stat(marker.OldPath); oerr == nil {
					os.Rename(marker.OldPath, marker.ExePath)
					return helperFail(&marker, log, "agent died mid-swap and staged exe is gone; old exe restored")
				}
			}
			marker.State = "swapped"
			writeJSONAtomic(pendingPath, &marker)
		}
	}

	if waitUpdateHealth(&marker, healthWindow, log) {
		writeJSONAtomic(filepath.Join(marker.UpdatesDir, updateResultFile), &updateResultMarker{
			RequestID: marker.RequestID, Status: "applied",
			FromVersion: marker.FromVersion, ToVersion: marker.ToVersion,
			Detail: "new binary proved health inside the window",
			Health: "ok", At: time.Now().UTC().Format(time.RFC3339),
		})
		os.Remove(pendingPath)
		os.Remove(filepath.Join(marker.UpdatesDir, updateBootAttempt))
		os.Remove(marker.StagedPath)
		os.Remove(marker.OldPath) // previous-<version>.exe copy is the retained rollback
		log.printf("update applied: %s healthy", marker.ToVersion)
		return nil
	}
	return helperRollback(&marker, log, pendingPath, child,
		fmt.Sprintf("new binary %s did not prove health within %s", marker.ToVersion, healthWindow))
}

func helperFail(marker *updatePendingMarker, log *helperLog, detail string) error {
	writeJSONAtomic(filepath.Join(marker.UpdatesDir, updateResultFile), &updateResultMarker{
		RequestID: marker.RequestID, Status: "failed",
		FromVersion: marker.FromVersion, ToVersion: marker.ToVersion,
		Detail: detail, At: time.Now().UTC().Format(time.RFC3339),
	})
	os.Remove(filepath.Join(marker.UpdatesDir, updatePendingFile))
	log.printf("update failed: %s", detail)
	return errors.New(detail)
}

// helperRollback swaps the old exe back, records rolled_back, and
// gets the old binary running again (exec: start it; scm: kill the
// new pid so failure actions restart the restored exe). then it
// health-checks the old version — healthz works even when the
// rollback target predates phase 2b.2 and writes no markers.
func helperRollback(marker *updatePendingMarker, log *helperLog, pendingPath string, child *exec.Cmd, detail string) error {
	log.printf("rolling back: %s", detail)
	if err := rollbackExeFiles(marker.ExePath, marker.OldPath, marker.FailedPath); err != nil {
		// last resort: the previous copy in updates/.
		if cerr := copyFileSync(marker.PreviousPath, marker.ExePath, 0o755); cerr != nil {
			return helperFail(marker, log, detail+"; rollback swap failed ("+err.Error()+") and previous-copy restore failed ("+cerr.Error()+")")
		}
		log.printf("rollback swap failed (%v); restored exe from previous copy", err)
	}
	result := &updateResultMarker{
		RequestID: marker.RequestID, Status: "rolled_back",
		FromVersion: marker.FromVersion, ToVersion: marker.ToVersion,
		Detail: detail, At: time.Now().UTC().Format(time.RFC3339),
	}
	writeJSONAtomic(filepath.Join(marker.UpdatesDir, updateResultFile), result)
	os.Remove(pendingPath)

	if marker.RestartMode == "exec" {
		if child != nil && child.Process != nil {
			child.Process.Kill()
			child.Wait()
		}
		if _, err := startServeProcess(marker, log); err != nil {
			log.printf("restart old binary failed: %v", err)
		}
	} else {
		var attempt updateBootMarker
		if err := readJSONFile(filepath.Join(marker.UpdatesDir, updateBootAttempt), &attempt); err == nil &&
			attempt.RequestID == marker.RequestID && attempt.PID > 0 && attempt.PID != marker.OldPID {
			log.printf("killing new-binary pid %d so service failure actions restart the restored exe", attempt.PID)
			killPID(attempt.PID)
		} else {
			log.printf("no boot-attempt pid to kill; next service restart runs the restored exe")
		}
	}
	if waitHealthzVersion(marker.Port, marker.FromVersion, updateRollbackWait) {
		result.Health = "ok: " + marker.FromVersion + " answering healthz"
		log.printf("rollback healthy: %s answering", marker.FromVersion)
	} else {
		result.Health = "unverified: " + marker.FromVersion + " did not answer healthz inside the window"
		log.printf("rollback health unverified: %s not answering", marker.FromVersion)
	}
	// preserve the audited flag if the agent already recorded this.
	var current updateResultMarker
	if err := readJSONFile(filepath.Join(marker.UpdatesDir, updateResultFile), &current); err == nil {
		result.Audited = current.Audited
	}
	writeJSONAtomic(filepath.Join(marker.UpdatesDir, updateResultFile), result)
	return nil
}

func startServeProcess(marker *updatePendingMarker, log *helperLog) (*exec.Cmd, error) {
	cmd := exec.Command(marker.ExePath, marker.ServeArgs...)
	cmd.Env = append(os.Environ(),
		"LOCAL_AGENT_UPDATE_PENDING="+filepath.Join(marker.UpdatesDir, updatePendingFile),
		"LOCAL_AGENT_UPDATE_PORT="+fmt.Sprint(marker.Port),
	)
	logFile, err := os.OpenFile(filepath.Join(marker.UpdatesDir, "serve.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err == nil {
		cmd.Stdout = logFile
		cmd.Stderr = logFile
		defer logFile.Close()
	}
	detachProcess(cmd)
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	log.printf("started %s (pid %d) args %v", marker.ExePath, cmd.Process.Pid, marker.ServeArgs)
	return cmd, nil
}

// waitUpdateHealth polls for proof the new binary is up: boot-ok
// marker matching the request (required when from == to, where the
// version alone proves nothing), or healthz reporting the new
// version when it differs from the old.
func waitUpdateHealth(marker *updatePendingMarker, window time.Duration, log *helperLog) bool {
	deadline := time.Now().Add(window)
	for time.Now().Before(deadline) {
		var bootOK updateBootMarker
		if err := readJSONFile(filepath.Join(marker.UpdatesDir, updateBootOKFile), &bootOK); err == nil &&
			bootOK.RequestID == marker.RequestID && bootOK.Version == marker.ToVersion {
			log.printf("boot-ok marker for %s", marker.ToVersion)
			return true
		}
		if marker.ToVersion != marker.FromVersion && healthzVersion(marker.Port) == marker.ToVersion {
			log.printf("healthz reporting %s", marker.ToVersion)
			return true
		}
		time.Sleep(500 * time.Millisecond)
	}
	return false
}

func waitHealthzVersion(port int, want string, window time.Duration) bool {
	deadline := time.Now().Add(window)
	for time.Now().Before(deadline) {
		if healthzVersion(port) == want {
			return true
		}
		time.Sleep(500 * time.Millisecond)
	}
	return false
}

func healthzVersion(port int) string {
	if port <= 0 {
		return ""
	}
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/healthz", port))
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	var body struct {
		Status  string `json:"status"`
		Version string `json:"version"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&body); err != nil {
		return ""
	}
	if body.Status != "ok" {
		return ""
	}
	return body.Version
}

func waitPIDExit(pid int, window time.Duration) bool {
	if pid <= 0 {
		return true
	}
	deadline := time.Now().Add(window)
	for time.Now().Before(deadline) {
		if !processAlive(pid) {
			return true
		}
		time.Sleep(250 * time.Millisecond)
	}
	return !processAlive(pid)
}

func killPID(pid int) {
	if p, err := os.FindProcess(pid); err == nil {
		p.Kill()
	}
}
