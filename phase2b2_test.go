package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// phase 2b.2 gate tests (spec section 11, signed self-update subset).
// the authenticator is generated keys (webauthn_test.go); the release
// server is a local httptest fake reached only through the internal
// fetcher seam — the tool surface and signed caps still pin the
// github url pattern, so the seam is unreachable by a proposal.
// nothing here touches a real phone, github, or the Lenovo.

const testCurrentVersion = "0.3.2-phase2b1"
const testNextVersion = "0.3.3-phase2b2"

func updateRig(t *testing.T) *testRig {
	t.Helper()
	rig := newTestRig(t)
	rig.agent.currentVersion = testCurrentVersion
	return rig
}

func validUpdateRequest() updateRequest {
	return updateRequest{
		Version:   testNextVersion,
		URL:       updateURLPrefix + "v" + testNextVersion + "/" + updateAssetName,
		ZipSHA256: strings.Repeat("a", 64),
		ExeSHA256: strings.Repeat("b", 64),
		Changelog: "phase 2b.2 signed self-update",
	}
}

func proposeUpdateOK(t *testing.T, rig *testRig, req updateRequest) map[string]any {
	t.Helper()
	view, err := rig.agent.proposeUpdate(req)
	if err != nil {
		t.Fatalf("proposeUpdate %+v: %v", req, err)
	}
	return view
}

func clearPending(rig *testRig) {
	rig.agent.approve.mu.Lock()
	rig.agent.approve.signables = nil
	rig.agent.approve.mu.Unlock()
	resetProposalRate(rig)
}

func cloneUpdate(u *updateProposal) *updateProposal {
	c := *u
	return &c
}

func updateMessage(t *testing.T, rig *testRig, auth *testAuthenticator, signed *updateProposal) signedMessage {
	t.Helper()
	p := rig.agent.approve.firstSignable()
	if p == nil {
		t.Fatal("updateMessage with no pending proposal")
	}
	challenge := challengeFor(signed.canonicalBytes(), p.nonce, rig.agent.cfg.NodeName)
	a := auth.assertion(t, challenge)
	// page wire shape (slice 2 contract): kind approval + update echo.
	return signedMessage{Kind: "approval", RequestID: p.requestID, Update: signed, Assertion: &a}
}

func TestUpdateCanonicalFixtures(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "canonical-fixtures.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fx struct {
		Update []struct {
			Name            string         `json:"name"`
			Update          updateProposal `json:"update"`
			CanonicalBytes  string         `json:"canonical_bytes"`
			CanonicalSHA256 string         `json:"canonical_sha256"`
			NonceB64URL     string         `json:"nonce_b64url"`
			NodeID          string         `json:"node_id"`
			ChallengeB64URL string         `json:"challenge_b64url"`
		} `json:"update_vectors"`
	}
	if err := json.Unmarshal(data, &fx); err != nil {
		t.Fatal(err)
	}
	if len(fx.Update) == 0 {
		t.Fatal("no update fixture vectors")
	}
	for _, v := range fx.Update {
		if got := string(v.Update.canonicalBytes()); got != v.CanonicalBytes {
			t.Fatalf("%s canonical bytes:\n got %s\nwant %s", v.Name, got, v.CanonicalBytes)
		}
		if got := v.Update.canonicalHash(); got != v.CanonicalSHA256 {
			t.Fatalf("%s canonical hash %s != %s", v.Name, got, v.CanonicalSHA256)
		}
		nonce, err := b64urlDecode(v.NonceB64URL)
		if err != nil {
			t.Fatal(err)
		}
		challenge := challengeFor(v.Update.canonicalBytes(), nonce, v.NodeID)
		if got := b64urlEncode(challenge); got != v.ChallengeB64URL {
			t.Fatalf("%s challenge %s != %s", v.Name, got, v.ChallengeB64URL)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"0.3.3-phase2b2", "0.3.2-phase2b1", 1},
		{"0.3.2-phase2b1", "0.3.3-phase2b2", -1},
		{"0.3.3-phase2b2", "0.3.3-phase2b2", 0},
		{"1.0.0", "1.0.0-rc1", 1},
		{"1.0.0-rc2", "1.0.0-rc10", -1}, // alpha ids compare lexically: rc10 < rc2 is wrong for humans, documented semver-ish; dotted numeric ids order numerically below
		{"1.0.0-rc.2", "1.0.0-rc.10", -1},
		{"0.10.0", "0.9.9", 1},
	} {
		// rc2 vs rc10 lexical: "rc10" < "rc2", so compare(rc2, rc10) = 1.
		want := c.want
		if c.a == "1.0.0-rc2" {
			want = 1
		}
		if got := compareVersions(c.a, c.b); got != want {
			t.Fatalf("compareVersions(%s,%s) = %d, want %d", c.a, c.b, got, want)
		}
	}
	for _, bad := range []string{"", "v1.2.3", "1.2", "1.2.3.4", "1.2.x", "1.2.3+build", "1.2.3-", "1.2.3-a/b"} {
		if _, _, err := parseVersion(bad); err == nil {
			t.Fatalf("parseVersion(%q) accepted", bad)
		}
	}
}

func TestUpdateCaps(t *testing.T) {
	rig := updateRig(t)
	base := validUpdateRequest()
	cases := map[string]func(*updateRequest){
		"http url":     func(r *updateRequest) { r.URL = strings.Replace(r.URL, "https://", "http://", 1) },
		"other host":   func(r *updateRequest) { r.URL = strings.Replace(r.URL, "github.com", "evil.example", 1) },
		"other repo":   func(r *updateRequest) { r.URL = strings.Replace(r.URL, "ozmos343/local-agent", "ozmos343/other", 1) },
		"other asset":  func(r *updateRequest) { r.URL = strings.Replace(r.URL, updateAssetName, "local-agent.zip", 1) },
		"query string": func(r *updateRequest) { r.URL += "?x=1" },
		"fragment":     func(r *updateRequest) { r.URL += "#x" },
		"extra path":   func(r *updateRequest) { r.URL += "/extra" },
		"tag mismatch": func(r *updateRequest) { r.URL = strings.Replace(r.URL, "v"+testNextVersion, "v9.9.9", 1) },
		"downgrade no flag": func(r *updateRequest) {
			r.Version = "0.3.1-phase2b"
			r.URL = updateURLPrefix + "v0.3.1-phase2b/" + updateAssetName
		},
		"equal no flag": func(r *updateRequest) {
			r.Version = testCurrentVersion
			r.URL = updateURLPrefix + "v" + testCurrentVersion + "/" + updateAssetName
		},
		"upgrade with flag": func(r *updateRequest) { r.Rollback = true },
		"zip hash upper":    func(r *updateRequest) { r.ZipSHA256 = strings.Repeat("A", 64) },
		"exe hash short":    func(r *updateRequest) { r.ExeSHA256 = strings.Repeat("b", 63) },
		"hash non-hex":      func(r *updateRequest) { r.ZipSHA256 = strings.Repeat("g", 64) },
		"changelog empty":   func(r *updateRequest) { r.Changelog = "  " },
		"changelog long":    func(r *updateRequest) { r.Changelog = strings.Repeat("x", updateChangelogMax+1) },
		"changelog u2028":   func(r *updateRequest) { r.Changelog = "bad\u2028line" },
		"version garbage":   func(r *updateRequest) { r.Version = "latest" },
	}
	for name, mutate := range cases {
		req := base
		mutate(&req)
		if _, err := rig.agent.proposeUpdate(req); err == nil {
			t.Fatalf("%s: proposal accepted", name)
		}
		clearPending(rig)
	}
	// rollback-flagged equal (reinstall drill) and older both propose.
	for _, v := range []string{testCurrentVersion, "0.3.1-phase2b"} {
		req := base
		req.Version = v
		req.Rollback = true
		req.URL = updateURLPrefix + v + "/" + updateAssetName // bare tag also accepted
		view := proposeUpdateOK(t, rig, req)
		if view["rollback"] != true || view["kind"] != "update" {
			t.Fatalf("rollback proposal view: %v", view)
		}
		clearPending(rig)
	}
}

func TestUpdateProposalLifecycle(t *testing.T) {
	rig := updateRig(t)
	req := validUpdateRequest()
	result := rig.callTool(t, "update_propose", map[string]any{
		"version": req.Version, "url": req.URL,
		"zip_sha256": req.ZipSHA256, "exe_sha256": req.ExeSHA256,
		"changelog": req.Changelog,
	})
	if result["isError"] == true {
		t.Fatalf("update_propose refused: %v", result)
	}
	structured := result["structuredContent"].(map[string]any)
	requestID := structured["request_id"].(string)
	if structured["kind"] != "update" || structured["status"] != "pending" ||
		structured["version"] != testNextVersion || structured["current_version"] != testCurrentVersion {
		t.Fatalf("update proposal view: %v", structured)
	}
	if names := rig.toolNames(t); len(names) != 15 || !names["update_propose"] || names["file_delete"] {
		t.Fatalf("tool list with update pending: %v", names)
	}
	// rig pins max_signable=1: a grant proposal queues fifo
	// behind the update, no nonce (phase 3.6).
	resetProposalRate(rig)
	queuedGrant, err := rig.agent.proposeGrant(grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, Reason: "x"})
	if err != nil {
		t.Fatalf("grant proposal while update signable: %v", err)
	}
	if queuedGrant["status"] != "queued" || queuedGrant["nonce_b64url"] != nil {
		t.Fatalf("queued grant view: %v", queuedGrant)
	}
	if _, err := rig.agent.cancelQueuedProposal(queuedGrant["request_id"].(string), "test cleanup"); err != nil {
		t.Fatal(err)
	}
	if st := rig.agent.proposalStatus(requestID); st["status"] != "pending" || st["kind"] != "update" || st["version"] != testNextVersion {
		t.Fatalf("status: %v", st)
	}
	// expiry is a denial by silence, kind preserved.
	base := time.Now()
	rig.agent.approve.now = func() time.Time { return base.Add(proposalExpiry + time.Minute) }
	if st := rig.agent.proposalStatus(requestID); st["status"] != "expired" || st["kind"] != "update" {
		t.Fatalf("status after expiry: %v", st)
	}
	rig.agent.approve.now = time.Now
	if !hasAuditEvent(auditEvents(t, rig), "proposal_expired") {
		t.Fatal("update proposal expiry not audited")
	}
}

func TestSignedUpdateHappyPathAndReplay(t *testing.T) {
	rig := updateRig(t)
	auth := newTestAuthenticator(t, coseAlgES256)
	enrollKey(t, rig, auth, "phone")
	var launched *updateProposal
	rig.agent.updateApplyHook = func(u *updateProposal) { launched = u }

	view := proposeUpdateOK(t, rig, validUpdateRequest())
	requestID := view["request_id"].(string)
	signed := cloneUpdate(rig.agent.approve.firstSignable().update)
	msg := updateMessage(t, rig, auth, signed)
	// wire round-trip as the relay would carry it
	wire, _ := json.Marshal(msg)
	var decoded signedMessage
	if err := json.Unmarshal(wire, &decoded); err != nil {
		t.Fatal(err)
	}
	result, err := rig.agent.processSignedMessage(decoded, "relay")
	if err != nil {
		t.Fatalf("signed update refused: %v", err)
	}
	if result["status"] != "approved" || result["kind"] != "update" || result["version"] != testNextVersion {
		t.Fatalf("result: %v", result)
	}
	if launched == nil || launched.Version != testNextVersion || launched.ID != requestID {
		t.Fatalf("apply not launched: %+v", launched)
	}
	// no grant was issued by the signed update
	if active, _ := rig.agent.grants.list(); len(active) != 0 {
		t.Fatalf("signed update issued grants: %v", active)
	}
	if st := rig.agent.proposalStatus(requestID); st["status"] != "approved" || st["kind"] != "update" {
		t.Fatalf("status: %v", st)
	}
	// replay: nonce burned, second delivery refuses and launches nothing new
	launched = nil
	if _, err := rig.agent.processSignedMessage(decoded, "relay"); err == nil {
		t.Fatal("replayed signed update accepted")
	}
	if launched != nil {
		t.Fatal("replay launched a second apply")
	}
	if !hasAuditEvent(auditEvents(t, rig), "update_approved") {
		t.Fatal("update approval not audited")
	}
}

func TestUpdateKindConfusion(t *testing.T) {
	rig := updateRig(t)
	auth := newTestAuthenticator(t, coseAlgES256)
	enrollKey(t, rig, auth, "phone")
	launched := false
	rig.agent.updateApplyHook = func(u *updateProposal) { launched = true }

	// signed update answering a grant proposal: refuses, no grant, no apply.
	propose(t, rig, grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, TTLSeconds: 600, Reason: "grant pending"})
	p := rig.agent.approve.firstSignable()
	upd := &updateProposal{
		Action: "update", Changelog: "x", CurrentVersion: testCurrentVersion,
		ExeSHA256: strings.Repeat("b", 64), ZipSHA256: strings.Repeat("a", 64),
		ExpiresAt: p.expiresAt, ID: p.requestID, IssuedAt: time.Now().UTC().Truncate(time.Second),
		IssuedBy: "oz-phone-passkey", NodeID: rig.agent.cfg.NodeName,
		URL: validUpdateRequest().URL, Version: testNextVersion,
	}
	if _, err := rig.agent.processSignedMessage(updateMessage(t, rig, auth, upd), "relay"); err == nil {
		t.Fatal("signed update answered a grant proposal")
	}
	if launched {
		t.Fatal("crossed update launched apply")
	}
	if active, _ := rig.agent.grants.list(); len(active) != 0 {
		t.Fatal("crossed update issued a grant")
	}

	// signed grant approval answering an update proposal: refuses.
	resetProposalRate(rig)
	proposeUpdateOK(t, rig, validUpdateRequest())
	fakeGrant := &grant{
		ID: "grant-x", Verbs: []string{"D"}, Paths: []string{rig.root},
		Tools: []string{}, URLs: []string{}, Backups: true, RecursivePaths: []string{},
		IssuedBy: "oz-phone-passkey", IssuedAt: time.Now().UTC().Truncate(time.Second),
		ExpiresAt: time.Now().Add(10 * time.Minute), Reason: "crossed",
	}
	if _, err := rig.agent.processSignedMessage(approvalMessage(t, rig, auth, fakeGrant), "relay"); err == nil {
		t.Fatal("signed grant approval answered an update proposal")
	}
	if launched {
		t.Fatal("crossed approval launched apply")
	}
	if active, _ := rig.agent.grants.list(); len(active) != 0 {
		t.Fatal("crossed approval issued a grant")
	}

	// signed enroll/widen/extend never update and do not burn the pending update.
	resetProposalRate(rig)
	view := proposeUpdateOK(t, rig, validUpdateRequest())
	for _, kind := range []string{"enroll", "widen", "extend", "issue"} {
		if _, err := rig.agent.processSignedMessage(signedMessage{Kind: kind}, "relay"); err == nil {
			t.Fatalf("signed %s accepted", kind)
		}
	}
	if st := rig.agent.proposalStatus(view["request_id"].(string)); st["status"] != "pending" {
		t.Fatalf("pending update disturbed by refused kinds: %v", st)
	}
	// ambiguous message carrying both objects refuses and burns.
	signed := cloneUpdate(rig.agent.approve.firstSignable().update)
	msg := updateMessage(t, rig, auth, signed)
	msg.Proposal = fakeGrant
	if _, err := rig.agent.processSignedMessage(msg, "relay"); err == nil {
		t.Fatal("ambiguous update+grant message accepted")
	}
	if launched {
		t.Fatal("ambiguous message launched apply")
	}
}

func TestUpdateDenialSharedCooldown(t *testing.T) {
	rig := updateRig(t)
	auth := newTestAuthenticator(t, coseAlgES256)
	enrollKey(t, rig, auth, "phone")
	view := proposeUpdateOK(t, rig, validUpdateRequest())
	result, err := rig.agent.processSignedMessage(denialMessage(t, rig, auth, "not tonight"), "relay")
	if err != nil {
		t.Fatalf("update denial refused: %v", err)
	}
	if result["status"] != "denied" || result["kind"] != "update" || result["cooldown_seconds"] != int64(60) {
		t.Fatalf("denial result: %v", result)
	}
	st := rig.agent.proposalStatus(view["request_id"].(string))
	if st["status"] != "denied" || st["kind"] != "update" || st["denial_text"] != "not tonight" {
		t.Fatalf("status: %v", st)
	}
	// the cooldown is shared: grant proposals cool down too.
	resetProposalRate(rig)
	if _, err := rig.agent.proposeGrant(grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, Reason: "x"}); err == nil {
		t.Fatal("grant proposal accepted inside update-denial cooldown")
	}
	if _, err := rig.agent.proposeUpdate(validUpdateRequest()); err == nil {
		t.Fatal("update proposal accepted inside its own denial cooldown")
	}
}

func TestSignedUpdateTampered(t *testing.T) {
	rig := updateRig(t)
	auth := newTestAuthenticator(t, coseAlgES256)
	enrollKey(t, rig, auth, "phone")
	launched := false
	rig.agent.updateApplyHook = func(u *updateProposal) { launched = true }

	// validly signed, but not the pending object (hash swapped):
	// updates do not narrow, any diff refuses.
	proposeUpdateOK(t, rig, validUpdateRequest())
	tampered := cloneUpdate(rig.agent.approve.firstSignable().update)
	tampered.ExeSHA256 = strings.Repeat("c", 64)
	if _, err := rig.agent.processSignedMessage(updateMessage(t, rig, auth, tampered), "relay"); err == nil {
		t.Fatal("tampered signed update accepted")
	}
	// signature over the pending bytes, object edited after signing.
	resetProposalRate(rig)
	proposeUpdateOK(t, rig, validUpdateRequest())
	signed := cloneUpdate(rig.agent.approve.firstSignable().update)
	msg := updateMessage(t, rig, auth, signed)
	msg.Update.Changelog = "edited after signing"
	if _, err := rig.agent.processSignedMessage(msg, "relay"); err == nil {
		t.Fatal("post-signing edit accepted")
	}
	if launched {
		t.Fatal("tampered update launched apply")
	}
}

// --- apply path ---

func makeReleaseZip(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	// deterministic-ish order: exe first, then the rest sorted by name
	names := []string{}
	for n := range entries {
		names = append(names, n)
	}
	for i := 0; i < len(names); i++ {
		for j := i + 1; j < len(names); j++ {
			if names[j] < names[i] {
				names[i], names[j] = names[j], names[i]
			}
		}
	}
	for _, n := range names {
		w, err := zw.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(entries[n])); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// fakeReleaseServer serves zipBytes over httptest; the fetcher seam
// is the only route to it (internal, never tool-reachable).
func fakeReleaseFetcher(t *testing.T, zipBytes []byte) updateFetcher {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(zipBytes)
	}))
	t.Cleanup(srv.Close)
	return func(ctx context.Context, rawURL string, w io.Writer) (int64, error) {
		resp, err := http.Get(srv.URL + "/local-agent-windows-amd64.zip")
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		return io.Copy(w, resp.Body)
	}
}

func applyRig(t *testing.T, exeContent string) (*testRig, string) {
	t.Helper()
	rig := updateRig(t)
	installDir := t.TempDir()
	exePath := filepath.Join(installDir, "local-agent.exe")
	if err := os.WriteFile(exePath, []byte(exeContent), 0o755); err != nil {
		t.Fatal(err)
	}
	rig.agent.exePath = exePath
	rig.agent.exitProcess = func(code int) { t.Fatalf("exitProcess(%d) on a failing apply", code) }
	return rig, exePath
}

func approvedUpdate(rig *testRig, zipHash, exeHash string) *updateProposal {
	return &updateProposal{
		Action: "update", Changelog: "test", CurrentVersion: testCurrentVersion,
		ExeSHA256: exeHash, ZipSHA256: zipHash,
		ExpiresAt: time.Now().Add(5 * time.Minute), ID: "req-test-apply",
		IssuedAt: time.Now().UTC().Truncate(time.Second),
		IssuedBy: "oz-phone-passkey", NodeID: rig.agent.cfg.NodeName,
		URL: validUpdateRequest().URL, Version: testNextVersion,
	}
}

func TestUpdateApplyHashMismatchNoSwap(t *testing.T) {
	exeContent := "new exe bytes"
	zipBytes := makeReleaseZip(t, map[string]string{
		"local-agent/local-agent.exe": exeContent,
		"local-agent/install.ps1":     "# installer",
		"local-agent/README.md":       "# readme",
	})
	for name, upd := range map[string]func(*testRig) *updateProposal{
		"zip hash mismatch": func(rig *testRig) *updateProposal {
			return approvedUpdate(rig, strings.Repeat("0", 64), sha256HexBytes([]byte(exeContent)))
		},
		"exe hash mismatch": func(rig *testRig) *updateProposal {
			return approvedUpdate(rig, sha256HexBytes(zipBytes), strings.Repeat("0", 64))
		},
	} {
		rig, exePath := applyRig(t, "old exe bytes")
		rig.agent.updateFetch = fakeReleaseFetcher(t, zipBytes)
		u := upd(rig)
		rig.agent.applyUpdate(u)
		got, _ := os.ReadFile(exePath)
		if string(got) != "old exe bytes" {
			t.Fatalf("%s: exe swapped despite mismatch: %q", name, got)
		}
		if st := rig.agent.proposalStatus(u.ID); st["status"] != "update_failed" {
			t.Fatalf("%s: status %v, want update_failed", name, st)
		}
		if !hasAuditEvent(auditEvents(t, rig), "update_failed") {
			t.Fatalf("%s: failure not audited", name)
		}
		if _, err := os.Stat(filepath.Join(rig.agent.updatesDir(), updatePendingFile)); !os.IsNotExist(err) {
			t.Fatalf("%s: pending marker left behind", name)
		}
	}
}

func TestExtractUpdateExeRefusals(t *testing.T) {
	good := map[string]string{"local-agent/local-agent.exe": "exe"}
	cases := map[string]map[string]string{
		"zip-slip":        {"local-agent/local-agent.exe": "exe", "../evil.exe": "x"},
		"absolute":        {"local-agent/local-agent.exe": "exe", "/etc/passwd": "x"},
		"backslash":       {"local-agent/local-agent.exe": "exe", `local-agent\evil.exe`: "x"},
		"extra spec":      {"local-agent/local-agent.exe": "exe", "local-agent/SPEC.md": "x"},
		"extra fixtures":  {"local-agent/local-agent.exe": "exe", "local-agent/testdata/canonical-fixtures.json": "x"},
		"second exe":      {"local-agent/local-agent.exe": "exe", "install.ps1": "x", "README.md": "x", "local-agent/install.ps1": "y", "local-agent/README.md": "z", "local-agent/": "", "a": "1", "b": "2", "c": "3"},
		"no exe":          {"local-agent/install.ps1": "x"},
		"bare exe only":   {"local-agent.exe": "exe"},
		"nested slip":     {"local-agent/local-agent.exe": "exe", "local-agent/../evil": "x"},
		"drive letter":    {"local-agent/local-agent.exe": "exe", "C:/evil.exe": "x"},
		"good shape":      nil, // sentinel: use good
		"good bare files": {"local-agent/local-agent.exe": "exe", "install.ps1": "x", "README.md": "y"},
	}
	for name, entries := range cases {
		if entries == nil {
			entries = good
		}
		zipBytes := makeReleaseZip(t, entries)
		zipPath := filepath.Join(t.TempDir(), "r.zip")
		os.WriteFile(zipPath, zipBytes, 0o600)
		dest := filepath.Join(t.TempDir(), "staged.exe")
		hash, err := extractUpdateExe(zipPath, dest)
		if strings.HasPrefix(name, "good") {
			if err != nil {
				t.Fatalf("%s: refused: %v", name, err)
			}
			if hash != sha256HexBytes([]byte("exe")) {
				t.Fatalf("%s: hash %s", name, hash)
			}
			continue
		}
		if err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	// symlink entry refuses
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	hdr := &zip.FileHeader{Name: "local-agent/local-agent.exe", Method: zip.Deflate}
	hdr.SetMode(os.ModeSymlink | 0o777)
	w, _ := zw.CreateHeader(hdr)
	w.Write([]byte("/etc/passwd"))
	zw.Close()
	zipPath := filepath.Join(t.TempDir(), "r.zip")
	os.WriteFile(zipPath, buf.Bytes(), 0o600)
	if _, err := extractUpdateExe(zipPath, filepath.Join(t.TempDir(), "s.exe")); err == nil {
		t.Fatal("symlink exe entry accepted")
	}
}

func TestUpdateRedirectAllowlist(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://github.com/ozmos343/local-agent/releases/download/v1/x.zip":        true,
		"https://objects.githubusercontent.com/github-production-release-asset/1/x": true,
		"https://release-assets.githubusercontent.com/1/x":                          true,
		"http://github.com/x":                 false,
		"https://evil.example/x":              false,
		"https://github.com.evil.example/x":   false,
		"https://user@github.com/x":           false,
		"https://raw.githubusercontent.com/x": false,
	} {
		u, _ := url.Parse(raw)
		err := validateUpdateRedirect(u)
		if ok && err != nil {
			t.Fatalf("%s refused: %v", raw, err)
		}
		if !ok && err == nil {
			t.Fatalf("%s accepted", raw)
		}
	}
	// production fetcher refuses a non-pinned initial url before dialing
	_, err := fetchUpdateZipHTTPS(context.Background(), "https://evil.example/x.zip", io.Discard)
	if err == nil {
		t.Fatal("fetcher accepted off-pattern url")
	}
}

func TestCappedHashWriter(t *testing.T) {
	var buf bytes.Buffer
	h := sha256.New()
	cw := &cappedHashWriter{w: &buf, h: h, limit: 4}
	if _, err := cw.Write([]byte("12345")); err == nil {
		t.Fatal("over-cap write accepted")
	}
}

// scm-mode apply on linux fs semantics: rename pair + marker state +
// nonzero exit. the windows rename-running-exe + failure-action
// restart itself is drill-proven, not claimed here.
func TestSCMSwapApply(t *testing.T) {
	rig, exePath := applyRig(t, "old exe bytes")
	rig.agent.restartMode = "scm"
	exitCode := -1
	rig.agent.exitProcess = func(code int) { exitCode = code }
	helperSpawned := false
	rig.agent.spawnHelperHook = func(helperPath, pendingPath string) error {
		helperSpawned = true
		return nil
	}
	exeContent := "new exe bytes"
	zipBytes := makeReleaseZip(t, map[string]string{
		"local-agent/local-agent.exe": exeContent,
		"local-agent/install.ps1":     "# i",
		"local-agent/README.md":       "# r",
	})
	rig.agent.updateFetch = fakeReleaseFetcher(t, zipBytes)
	u := approvedUpdate(rig, sha256HexBytes(zipBytes), sha256HexBytes([]byte(exeContent)))
	rig.agent.applyUpdate(u)
	if exitCode != 1 {
		t.Fatalf("exit code %d, want 1 (failure-action restart)", exitCode)
	}
	if !helperSpawned {
		t.Fatal("helper not spawned")
	}
	got, _ := os.ReadFile(exePath)
	if string(got) != exeContent {
		t.Fatalf("exe not swapped: %q", got)
	}
	old, _ := os.ReadFile(exePath + ".old-" + testCurrentVersion)
	if string(old) != "old exe bytes" {
		t.Fatalf("old exe not kept aside: %q", old)
	}
	prev, _ := os.ReadFile(filepath.Join(rig.agent.updatesDir(), "previous-"+testCurrentVersion+".exe"))
	if string(prev) != "old exe bytes" {
		t.Fatalf("previous copy wrong: %q", prev)
	}
	var marker updatePendingMarker
	if err := readJSONFile(filepath.Join(rig.agent.updatesDir(), updatePendingFile), &marker); err != nil {
		t.Fatal(err)
	}
	if marker.State != "swapped" || marker.RestartMode != "scm" || marker.ToVersion != testNextVersion {
		t.Fatalf("marker: %+v", marker)
	}
	for _, ev := range []string{"update_applying", "update_staged", "update_swapped"} {
		if !hasAuditEvent(auditEvents(t, rig), ev) {
			t.Fatalf("missing audit event %s", ev)
		}
	}
}

func TestUpdateMarkerStatusAndBoot(t *testing.T) {
	rig := updateRig(t)
	dir := rig.agent.updatesDir()
	os.MkdirAll(dir, 0o700)
	// applied result survives restart: status from marker alone
	writeJSONAtomic(filepath.Join(dir, updateResultFile), &updateResultMarker{
		RequestID: "req-done", Status: "applied", FromVersion: testCurrentVersion,
		ToVersion: testNextVersion, At: time.Now().UTC().Format(time.RFC3339),
	})
	if st := rig.agent.proposalStatus("req-done"); st["status"] != "applied" || st["kind"] != "update" {
		t.Fatalf("marker status: %v", st)
	}
	// boot-ok: pending target == running version writes marker + audit,
	// and the result marker is audited exactly once.
	rig.agent.currentVersion = testNextVersion
	writeJSONAtomic(filepath.Join(dir, updatePendingFile), &updatePendingMarker{
		RequestID: "req-done", FromVersion: testCurrentVersion, ToVersion: testNextVersion,
		UpdatesDir: dir, State: "swapped",
	})
	rig.agent.noteUpdateBoot()
	var bootOK updateBootMarker
	if err := readJSONFile(filepath.Join(dir, updateBootOKFile), &bootOK); err != nil || bootOK.Version != testNextVersion {
		t.Fatalf("boot-ok marker: %+v %v", bootOK, err)
	}
	events := auditEvents(t, rig)
	if !hasAuditEvent(events, "update_boot_ok") || !hasAuditEvent(events, "update_applied") {
		t.Fatal("boot-ok / applied not audited")
	}
	rig.agent.noteUpdateBoot()
	count := 0
	for _, e := range auditEvents(t, rig) {
		if e.Event == "update_applied" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("update_applied audited %d times, want 1", count)
	}
}

// relay: update proposal posts like a grant (kind + summary fields),
// re-post healing covers it, signed update answer collected.
func TestRelayUpdateProposal(t *testing.T) {
	fake := newFakeRelay()
	srv := httptest.NewServer(fake.handler())
	defer srv.Close()
	rig := newRelayRig(t, srv.URL)
	rig.agent.currentVersion = testCurrentVersion
	rig.agent.relay.interval = time.Hour
	auth := newTestAuthenticator(t, coseAlgES256)
	enrollKey(t, rig, auth, "phone")
	launched := make(chan *updateProposal, 1)
	rig.agent.updateApplyHook = func(u *updateProposal) { launched <- u }

	view := proposeUpdateOK(t, rig, validUpdateRequest())
	requestID := view["request_id"].(string)
	driveUntil := func(what string, cond func() bool) {
		waitFor(t, what, func() bool {
			rig.agent.relay.cycle()
			return cond()
		})
	}
	driveUntil("update proposal posted", func() bool {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		_, stored := fake.proposals[requestID]
		return stored
	})
	fake.mu.Lock()
	payload := fake.proposals[requestID]
	fake.mu.Unlock()
	for k, want := range map[string]any{
		"kind": "update", "version": testNextVersion,
		"current_version": testCurrentVersion, "rollback": false,
	} {
		if payload[k] != want {
			t.Fatalf("relay payload %s = %v, want %v (payload %v)", k, payload[k], want, payload)
		}
	}
	for _, k := range []string{"canonical_bytes", "canonical_hash", "nonce_b64url", "challenge_b64url", "approval_url", "url", "zip_sha256", "exe_sha256", "changelog"} {
		if payload[k] == nil || payload[k] == "" {
			t.Fatalf("relay payload missing %s", k)
		}
	}
	// relay restart drops the mailbox; re-post heals it.
	fake.dropState()
	driveUntil("update proposal re-posted", func() bool {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		_, restored := fake.proposals[requestID]
		return restored
	})
	signed := cloneUpdate(rig.agent.approve.firstSignable().update)
	fake.mu.Lock()
	fake.responses[requestID] = updateMessage(t, rig, auth, signed)
	fake.mu.Unlock()
	driveUntil("signed update collected", func() bool {
		return rig.agent.proposalStatus(requestID)["status"] == "approved"
	})
	select {
	case u := <-launched:
		if u.Version != testNextVersion {
			t.Fatalf("launched %+v", u)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("apply not launched via relay")
	}
}

// --- linux swap harness (exec restart mode) ---
//
// the exe under test is a fake python agent script (old/new versions
// differ in the VERSION literal and health behavior); the helper is
// the real agent binary built from this package. this proves the
// helper swap + restart + health + rollback mechanics with real
// processes. the windows rename-running-exe + scm failure-action
// path shares swapExeFiles/rollbackExeFiles and is drill-proven.

var helperBinOnce sync.Once
var helperBinPath string
var helperBinErr error

func buildHelperBinary(t *testing.T) string {
	t.Helper()
	helperBinOnce.Do(func() {
		dir, err := os.MkdirTemp("", "local-agent-helper-")
		if err != nil {
			helperBinErr = err
			return
		}
		helperBinPath = filepath.Join(dir, "local-agent")
		goBin := filepath.Join(runtime.GOROOT(), "bin", "go")
		cmd := exec.Command(goBin, "build", "-o", helperBinPath, ".")
		out, err := cmd.CombinedOutput()
		if err != nil {
			helperBinErr = err
			helperBinPath = ""
			t.Logf("helper build output: %s", out)
		}
	})
	if helperBinErr != nil {
		t.Fatalf("build helper binary: %v", helperBinErr)
	}
	return helperBinPath
}

func fakeAgentScript(version string, healthy bool) string {
	return fmt.Sprintf(`#!/usr/bin/env python3
import os, json, time
from http.server import BaseHTTPRequestHandler, HTTPServer
VERSION = %q
HEALTHY = %s
pending = os.environ.get("LOCAL_AGENT_UPDATE_PENDING", "")
port = int(os.environ.get("LOCAL_AGENT_UPDATE_PORT", "0"))
here = os.path.dirname(os.path.abspath(__file__))
open(os.path.join(here, "fake.pid"), "w").write(str(os.getpid()))
if pending and os.path.exists(pending):
    marker = json.load(open(pending))
    updates = os.path.dirname(pending)
    attempt = {"request_id": marker["request_id"], "version": VERSION, "pid": os.getpid(), "at": "2026-12-16T00:00:00Z"}
    json.dump(attempt, open(os.path.join(updates, "boot-attempt.json"), "w"))
    if HEALTHY and marker["to_version"] == VERSION:
        json.dump(attempt, open(os.path.join(updates, "boot-ok.json"), "w"))
if not HEALTHY:
    while True:
        time.sleep(60)
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"status": "ok", "version": VERSION}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
HTTPServer(("127.0.0.1", port), H).serve_forever()
`, version, map[bool]string{true: "True", false: "False"}[healthy])
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

func killFakeAgent(t *testing.T, installDir string) {
	data, err := os.ReadFile(filepath.Join(installDir, "fake.pid"))
	if err != nil {
		return
	}
	if pid, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil {
		killPID(pid)
	}
}

func runExecSwapHarness(t *testing.T, newHealthy bool) (*testRig, string, *updateProposal) {
	t.Helper()
	helperBin := buildHelperBinary(t)
	oldScript := fakeAgentScript(testCurrentVersion, true)
	rig, exePath := applyRig(t, oldScript)
	installDir := filepath.Dir(exePath)
	t.Cleanup(func() { killFakeAgent(t, installDir) })
	rig.agent.restartMode = "exec"
	rig.agent.cfg.Port = freePort(t)
	if newHealthy {
		rig.agent.healthWindow = 20 * time.Second
	} else {
		rig.agent.healthWindow = 3 * time.Second
	}
	// dummy old process: the helper waits for this pid; the exit seam
	// kills it, standing in for the agent exiting.
	dummy := exec.Command("sleep", "120")
	if err := dummy.Start(); err != nil {
		t.Fatal(err)
	}
	rig.agent.updatePID = dummy.Process.Pid
	exitCode := -1
	rig.agent.exitProcess = func(code int) {
		exitCode = code
		dummy.Process.Kill()
		dummy.Wait()
	}
	rig.agent.spawnHelperHook = func(helperPath, pendingPath string) error {
		cmd := exec.Command(helperBin, "update-helper", "--pending", pendingPath)
		logFile, err := os.OpenFile(filepath.Join(rig.agent.updatesDir(), "helper-test.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err == nil {
			cmd.Stdout = logFile
			cmd.Stderr = logFile
			defer logFile.Close()
		}
		detachProcess(cmd)
		if err := cmd.Start(); err != nil {
			return err
		}
		return cmd.Process.Release()
	}
	newScript := fakeAgentScript(testNextVersion, newHealthy)
	zipBytes := makeReleaseZip(t, map[string]string{
		"local-agent/local-agent.exe": newScript,
		"local-agent/install.ps1":     "# i",
		"local-agent/README.md":       "# r",
	})
	rig.agent.updateFetch = fakeReleaseFetcher(t, zipBytes)
	u := approvedUpdate(rig, sha256HexBytes(zipBytes), sha256HexBytes([]byte(newScript)))
	rig.agent.applyUpdate(u)
	if exitCode != 0 {
		t.Fatalf("exec-mode exit code %d, want 0", exitCode)
	}
	// wait for the helper's terminal marker
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		var result updateResultMarker
		if err := readJSONFile(filepath.Join(rig.agent.updatesDir(), updateResultFile), &result); err == nil &&
			result.RequestID == u.ID && (result.Status == "applied" || result.Status == "rolled_back") {
			return rig, exePath, u
		}
		time.Sleep(200 * time.Millisecond)
	}
	logData, _ := os.ReadFile(filepath.Join(rig.agent.updatesDir(), updateHelperLog))
	t.Fatalf("helper never reached a terminal state; helper.log:\n%s", logData)
	return nil, "", nil
}

func TestLinuxSwapApplyExecMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("exec harness is the linux/dev mode")
	}
	rig, exePath, u := runExecSwapHarness(t, true)
	got, _ := os.ReadFile(exePath)
	if !strings.Contains(string(got), testNextVersion) {
		t.Fatalf("exe not swapped to new version:\n%s", got)
	}
	if st := rig.agent.proposalStatus(u.ID); st["status"] != "applied" {
		t.Fatalf("status %v, want applied", st)
	}
	if v := healthzVersion(rig.agent.cfg.Port); v != testNextVersion {
		t.Fatalf("healthz version %q, want %s (new binary running)", v, testNextVersion)
	}
	if _, err := os.Stat(filepath.Join(rig.agent.updatesDir(), "previous-"+testCurrentVersion+".exe")); err != nil {
		t.Fatalf("previous copy missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(rig.agent.updatesDir(), updatePendingFile)); !os.IsNotExist(err) {
		t.Fatal("pending marker not cleared after apply")
	}
}

func TestLinuxSwapRollbackOnHealthFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("exec harness is the linux/dev mode")
	}
	rig, exePath, u := runExecSwapHarness(t, false)
	got, _ := os.ReadFile(exePath)
	if !strings.Contains(string(got), testCurrentVersion) {
		t.Fatalf("exe not rolled back to old version:\n%s", got)
	}
	if st := rig.agent.proposalStatus(u.ID); st["status"] != "rolled_back" {
		t.Fatalf("status %v, want rolled_back", st)
	}
	// the old binary was restarted by the helper and answers healthz
	waitFor(t, "old version healthz after rollback", func() bool {
		return healthzVersion(rig.agent.cfg.Port) == testCurrentVersion
	})
	if _, err := os.Stat(filepath.Join(rig.agent.updatesDir(), "failed-"+testNextVersion+".exe")); err != nil {
		t.Fatalf("failed exe not kept aside: %v", err)
	}
}
