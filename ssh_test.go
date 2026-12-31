package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// phase 3.5 ssh gate tests (spec section 5). the managed file is
// a temp file, session kill/log are hooks, the authenticator is
// generated keys (webauthn_test.go). nothing touches a real sshd,
// phone, or network; windows session kill/log shapes are pinned
// by parser tests + cross-compile, proven on the Lenovo drill.

func testSSHKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var wire []byte
	put := func(b []byte) {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(b)))
		wire = append(wire, n[:]...)
		wire = append(wire, b...)
	}
	put([]byte("ssh-ed25519"))
	put(pub)
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(wire)
}

// enableSSH simulates the installer's one-time elevated setup in
// the rig: ssh_user recorded, managed dir + file created, sshd
// path pointing at an existing file, kill/log hooks recording.
type sshRigHooks struct {
	kills  []string
	events []sshLogEvent
}

func enableSSH(t *testing.T, rig *testRig) *sshRigHooks {
	t.Helper()
	rig.agent.cfg.SSHUser = "oz"
	managedDir := filepath.Join(rig.agent.cfg.configDir, "ssh")
	if err := os.MkdirAll(managedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	rig.agent.cfg.SSHManagedDir = managedDir
	if err := os.WriteFile(filepath.Join(managedDir, "authorized_keys"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	trusted := filepath.Join(rig.agent.cfg.configDir, "trusted_authorized_keys")
	if err := os.WriteFile(trusted, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	rig.agent.cfg.SSHTrustedFile = trusted
	sshdStub := filepath.Join(rig.agent.cfg.configDir, "sshd-stub")
	writeFile(t, sshdStub, "stub")
	rig.agent.cfg.SSHDPath = sshdStub
	hooks := &sshRigHooks{}
	rig.agent.sshKillHook = func(g *sshGrant, blunt bool, ports []int) (sshKillResult, error) {
		hooks.kills = append(hooks.kills, g.User+" "+g.fingerprint())
		attribution := "fingerprint-port-matched"
		if blunt {
			attribution = "unattributed-all-user-sshd-sessions"
		}
		return sshKillResult{
			KilledPIDs:  []int{4242},
			Attribution: attribution,
			Note:        "test kill",
		}, nil
	}
	rig.agent.sshLogHook = func(g *sshGrant, since time.Time) ([]sshLogEvent, error) {
		return hooks.events, nil
	}
	return hooks
}

func sshReq(rig *testRig, key string) sshRequest {
	return sshRequest{
		PublicKey: key, Cwd: rig.root, TTLSeconds: 3600,
		Reason: "sequential debug session",
	}
}

func sshMessage(t *testing.T, rig *testRig, auth *testAuthenticator, signed *sshGrant) signedMessage {
	t.Helper()
	var p *pendingProposal
	for _, q := range rig.agent.approve.signables {
		if q.kind == "ssh" && q.ssh.ID == signed.ID {
			p = q
		}
	}
	if p == nil {
		p = rig.agent.approve.firstSignable()
	}
	if p == nil {
		t.Fatal("sshMessage with no pending proposal")
	}
	challenge := challengeFor(signed.canonicalBytes(), p.nonce, rig.agent.cfg.NodeName)
	a := auth.assertion(t, challenge)
	return signedMessage{Kind: "approval", RequestID: p.requestID, SSH: signed, Assertion: &a}
}

func managedLines(t *testing.T, rig *testRig) []string {
	t.Helper()
	data, err := os.ReadFile(rig.agent.sshManagedFile())
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) != "" {
			out = append(out, line)
		}
	}
	return out
}

func TestSSHCanonicalFixtures(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "canonical-fixtures.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fx struct {
		SSH []struct {
			Name              string   `json:"name"`
			PathNormalization string   `json:"path_normalization"`
			SSH               sshGrant `json:"ssh"`
			CanonicalBytes    string   `json:"canonical_bytes"`
			CanonicalSHA256   string   `json:"canonical_sha256"`
			Fingerprint       string   `json:"fingerprint"`
			NonceB64URL       string   `json:"nonce_b64url"`
			NodeID            string   `json:"node_id"`
			ChallengeB64URL   string   `json:"challenge_b64url"`
		} `json:"ssh_vectors"`
	}
	if err := json.Unmarshal(data, &fx); err != nil {
		t.Fatal(err)
	}
	if len(fx.SSH) < 2 {
		t.Fatalf("ssh fixture vectors = %d, want >= 2", len(fx.SSH))
	}
	for _, v := range fx.SSH {
		windows := v.PathNormalization == "windows"
		if got := string(v.SSH.canonicalBytesFor(windows)); got != v.CanonicalBytes {
			t.Fatalf("%s canonical bytes:\n got %s\nwant %s", v.Name, got, v.CanonicalBytes)
		}
		if got := v.SSH.fingerprint(); got != v.Fingerprint {
			t.Fatalf("%s fingerprint %s != %s", v.Name, got, v.Fingerprint)
		}
		nonce, err := b64urlDecode(v.NonceB64URL)
		if err != nil {
			t.Fatal(err)
		}
		challenge := challengeFor(v.SSH.canonicalBytesFor(windows), nonce, v.NodeID)
		if got := b64urlEncode(challenge); got != v.ChallengeB64URL {
			t.Fatalf("%s challenge %s != %s", v.Name, got, v.ChallengeB64URL)
		}
	}
	// the pinned approve fixture, exact values from the page slice.
	pinned := fx.SSH[0]
	if pinned.CanonicalSHA256 != "416989e4f236e52b558192dbab3762ae6c00e2d5d43d6bd41173c4653f22312c" ||
		pinned.Fingerprint != "SHA256:2iFSwFPx7JCuS3xkCmyWi6/75fGrZ+YWPF9f8f1dH44" {
		t.Fatalf("pinned fixture drifted: sha=%s fp=%s", pinned.CanonicalSHA256, pinned.Fingerprint)
	}
}

func TestSSHKeyParseAndCaps(t *testing.T) {
	rig := newTestRig(t)
	enableSSH(t, rig)
	key := testSSHKey(t)
	base := sshReq(rig, key)
	if _, err := rig.agent.caps.validateAndBuildSSH(base, "oz-phone-passkey", "test-node", "oz", time.Now()); err != nil {
		t.Fatalf("valid ssh request refused: %v", err)
	}
	// default ttl fills 3600.
	req := base
	req.TTLSeconds = 0
	g, err := rig.agent.caps.validateAndBuildSSH(req, "oz-phone-passkey", "test-node", "oz", time.Now())
	if err != nil || g.TTLSeconds != 3600 {
		t.Fatalf("default ttl: %+v %v", g, err)
	}
	cases := map[string]func(*sshRequest){
		"ttl over max":       func(r *sshRequest) { r.TTLSeconds = 14401 },
		"ttl negative":       func(r *sshRequest) { r.TTLSeconds = -5 },
		"cwd outside roots":  func(r *sshRequest) { r.Cwd = rig.outside },
		"cwd missing":        func(r *sshRequest) { r.Cwd = filepath.Join(rig.root, "nope") },
		"missing reason":     func(r *sshRequest) { r.Reason = " " },
		"reason too long":    func(r *sshRequest) { r.Reason = strings.Repeat("x", 513) },
		"key with comment":   func(r *sshRequest) { r.PublicKey = key + " tacitus@vm" },
		"key with options":   func(r *sshRequest) { r.PublicKey = "from=\"*\" " + key },
		"rsa key":            func(r *sshRequest) { r.PublicKey = "ssh-rsa " + strings.Fields(key)[1] },
		"key bad base64":     func(r *sshRequest) { r.PublicKey = "ssh-ed25519 !!!" },
		"key truncated wire": func(r *sshRequest) { r.PublicKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA" },
		"private key":        func(r *sshRequest) { r.PublicKey = "-----BEGIN OPENSSH PRIVATE KEY-----" },
		"two keys":           func(r *sshRequest) { r.PublicKey = key + "\n" + key },
		"empty key":          func(r *sshRequest) { r.PublicKey = "" },
	}
	for name, mutate := range cases {
		req := base
		mutate(&req)
		if _, err := rig.agent.caps.validateAndBuildSSH(req, "oz-phone-passkey", "test-node", "oz", time.Now()); err == nil {
			t.Fatalf("%s: ssh request accepted", name)
		}
	}
	// user from config must be a valid login; unknown issuer refuses.
	if _, err := rig.agent.caps.validateAndBuildSSH(base, "oz-phone-passkey", "test-node", "oz; rm -rf", time.Now()); err == nil {
		t.Fatal("shell-metachar user accepted")
	}
	if _, err := rig.agent.caps.validateAndBuildSSH(base, "tacitus", "test-node", "oz", time.Now()); err == nil {
		t.Fatal("unknown issuer accepted")
	}
}

func TestSSHProposalSignedApprovalAndRevoke(t *testing.T) {
	rig := newTestRig(t)
	hooks := enableSSH(t, rig)
	auth := newTestAuthenticator(t, -7)
	enrollKey(t, rig, auth, "phone")
	key := testSSHKey(t)

	// R mode: 15 tools, ssh_propose present, ssh_revoke absent.
	names := rig.toolNames(t)
	if len(names) != 15 || !names["ssh_propose"] || names["ssh_revoke"] {
		t.Fatalf("R tool list: %v", names)
	}
	view, err := rig.agent.proposeSSH(sshReq(rig, key))
	if err != nil {
		t.Fatal(err)
	}
	if view["kind"] != "ssh" || view["status"] != "pending" || view["ssh"] == nil ||
		view["proposal"] == nil || view["fingerprint"] == "" || view["full_shell"] != true {
		t.Fatalf("ssh proposal view: %v", view)
	}
	if names := rig.toolNames(t); len(names) != 15 || names["ssh_revoke"] {
		t.Fatalf("proposal exposed tools: %v", names)
	}
	if lines := managedLines(t, rig); len(lines) != 0 {
		t.Fatalf("proposal wrote managed lines: %v", lines)
	}
	if st := rig.agent.proposalStatus(view["request_id"].(string)); st["status"] != "pending" ||
		st["kind"] != "ssh" || st["user"] != "oz" || st["fingerprint"] == "" {
		t.Fatalf("pending status: %v", st)
	}
	// approve exactly as the page echoes: object parsed from
	// canonical bytes, never a clone of the pending grant.
	var signed sshGrant
	if err := json.Unmarshal([]byte(view["canonical_bytes"].(string)), &signed); err != nil {
		t.Fatal(err)
	}
	msg := sshMessage(t, rig, auth, &signed)
	result, err := rig.agent.processSignedMessage(msg, "relay")
	if err != nil {
		t.Fatalf("signed ssh approval: %v", err)
	}
	if result["status"] != "approved" || result["kind"] != "ssh" || result["grant_id"] != signed.ID {
		t.Fatalf("approval result: %v", result)
	}
	lines := managedLines(t, rig)
	if len(lines) != 1 {
		t.Fatalf("managed lines after approval: %v", lines)
	}
	line := lines[0]
	for _, want := range []string{
		`expiry-time="`, `from="100.64.0.0/10"`, "no-agent-forwarding",
		"no-port-forwarding", "no-X11-forwarding", key, "local-agent-ssh:" + signed.ID,
	} {
		if !strings.Contains(line, want) {
			t.Fatalf("managed line missing %q:\n%s", want, line)
		}
	}
	if names := rig.toolNames(t); len(names) != 16 || !names["ssh_revoke"] {
		t.Fatalf("tools under ssh grant: %v", names)
	}
	health, _, err := rig.agent.callTool(context.Background(), "health", map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	h := health.(map[string]any)
	if h["ssh_available"] != true || h["live_ssh_grant"] != true || h["mode"] != "R+grant" {
		t.Fatalf("health under ssh grant: %v", h)
	}
	// cap 1 live: a second ssh proposal queues blocked-on-cap
	// (phase 3.6), it does not refuse and is not signable.
	resetProposalRate(rig)
	blockedView, err := rig.agent.proposeSSH(sshReq(rig, testSSHKey(t)))
	if err != nil {
		t.Fatalf("second ssh proposal while one live: %v", err)
	}
	if blockedView["status"] != "blocked" || blockedView["blocked_reason"] != blockedOnCap || blockedView["nonce_b64url"] != nil {
		t.Fatalf("blocked ssh view: %v", blockedView)
	}
	if _, err := rig.agent.cancelQueuedProposal(blockedView["request_id"].(string), "test cleanup"); err != nil {
		t.Fatal(err)
	}
	resetProposalRate(rig)
	// replay refuses.
	if _, err := rig.agent.processSignedMessage(msg, "relay"); err == nil {
		t.Fatal("replayed ssh approval accepted")
	}
	// ssh_revoke needs confirm + reason.
	for _, args := range []map[string]any{
		{"confirm": false, "reason": "done"},
		{"confirm": true},
		{"confirm": true, "reason": " "},
	} {
		if _, _, err := rig.agent.callTool(context.Background(), "ssh_revoke", args); err == nil {
			t.Fatalf("ssh_revoke %v accepted", args)
		}
	}
	out, _, err := rig.agent.callTool(context.Background(), "ssh_revoke",
		map[string]any{"confirm": true, "reason": "debug done"})
	if err != nil {
		t.Fatal(err)
	}
	if out.(map[string]any)["status"] != "revoked" {
		t.Fatalf("revoke result: %v", out)
	}
	if lines := managedLines(t, rig); len(lines) != 0 {
		t.Fatalf("managed lines after revoke: %v", lines)
	}
	if len(hooks.kills) != 1 || !strings.HasPrefix(hooks.kills[0], "oz SHA256:") {
		t.Fatalf("session kills: %v", hooks.kills)
	}
	if names := rig.toolNames(t); len(names) != 15 || names["ssh_revoke"] {
		t.Fatalf("tools after revoke: %v", names)
	}
	entries := auditEvents(t, rig)
	for _, ev := range []string{"proposal_created", "ssh_grant_issued", "ssh_key_authorized",
		"ssh_grant_revoked", "ssh_key_removed", "ssh_sessions_killed"} {
		if !hasAuditEvent(entries, ev) {
			t.Fatalf("audit missing %s", ev)
		}
	}
}

func TestSSHKindConfusionAndDenial(t *testing.T) {
	rig := newTestRig(t)
	enableSSH(t, rig)
	auth := newTestAuthenticator(t, -7)
	enrollKey(t, rig, auth, "phone")
	key := testSSHKey(t)

	// ssh approval answering a grant proposal refuses.
	propose(t, rig, grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}})
	fakeSSH, err := rig.agent.caps.validateAndBuildSSH(sshReq(rig, key), "oz-phone-passkey", rig.agent.cfg.NodeName, "oz", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rig.agent.processSignedMessage(sshMessage(t, rig, auth, fakeSSH), "relay"); err == nil {
		t.Fatal("ssh approval answered grant proposal")
	}
	if rig.agent.liveSSHGrant() != nil || len(managedLines(t, rig)) != 0 {
		t.Fatal("kind confusion authorized a key")
	}
	resetProposalRate(rig)

	// grant approval answering an ssh proposal refuses.
	if _, err := rig.agent.proposeSSH(sshReq(rig, key)); err != nil {
		t.Fatal(err)
	}
	fakeGrant, err := rig.agent.caps.validateAndBuild(
		grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, Reason: "x"},
		"oz-phone-passkey", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rig.agent.processSignedMessage(approvalMessage(t, rig, auth, fakeGrant), "relay"); err == nil {
		t.Fatal("grant approval answered ssh proposal")
	}
	resetProposalRate(rig)

	// edited scope (longer ttl) refuses even validly signed.
	view, err := rig.agent.proposeSSH(sshReq(rig, key))
	if err != nil {
		t.Fatal(err)
	}
	_ = view
	edited := *rig.agent.approve.firstSignable().ssh
	edited.TTLSeconds = 14400
	edited.ExpiresAt = edited.IssuedAt.Add(14400 * time.Second)
	if _, err := rig.agent.processSignedMessage(sshMessage(t, rig, auth, &edited), "relay"); err == nil {
		t.Fatal("edited ssh scope accepted")
	}
	if rig.agent.liveSSHGrant() != nil {
		t.Fatal("edited scope issued a grant")
	}
	resetProposalRate(rig)

	// denial answers an ssh proposal and starts the cooldown.
	view, err = rig.agent.proposeSSH(sshReq(rig, key))
	if err != nil {
		t.Fatal(err)
	}
	result, err := rig.agent.processSignedMessage(denialMessage(t, rig, auth, "not tonight"), "relay")
	if err != nil {
		t.Fatalf("ssh denial: %v", err)
	}
	if result["status"] != "denied" || result["kind"] != "ssh" {
		t.Fatalf("denial result: %v", result)
	}
	if st := rig.agent.proposalStatus(view["request_id"].(string)); st["status"] != "denied" || st["kind"] != "ssh" {
		t.Fatalf("status after denial: %v", st)
	}
	if _, err := rig.agent.proposeSSH(sshReq(rig, key)); err == nil {
		t.Fatal("proposal accepted during denial cooldown")
	}
}

func TestSSHUnavailableRefuses(t *testing.T) {
	rig := newTestRig(t)
	key := testSSHKey(t)
	// no ssh_user, no managed file: proposal refuses, health says so.
	if _, err := rig.agent.proposeSSH(sshReq(rig, key)); err == nil ||
		!strings.Contains(err.Error(), "ssh unavailable") {
		t.Fatalf("propose without setup: %v", err)
	}
	health, _, _ := rig.agent.callTool(context.Background(), "health", map[string]any{})
	h := health.(map[string]any)
	if h["ssh_available"] != false || h["ssh_unavailable_reason"] == "" {
		t.Fatalf("health ssh fields: %v", h)
	}
	// user set but trusted/managed files absent.
	rig.agent.cfg.SSHUser = "oz"
	resetProposalRate(rig)
	if _, err := rig.agent.proposeSSH(sshReq(rig, key)); err == nil ||
		!strings.Contains(err.Error(), "trusted") {
		t.Fatalf("propose without managed file: %v", err)
	}
	// managed file present but sshd absent at recorded path.
	enableSSH(t, rig)
	rig.agent.cfg.SSHDPath = filepath.Join(rig.agent.cfg.configDir, "no-sshd-here")
	resetProposalRate(rig)
	if _, err := rig.agent.proposeSSH(sshReq(rig, key)); err == nil ||
		!strings.Contains(err.Error(), "sshd") {
		t.Fatalf("propose without sshd: %v", err)
	}
}

func TestSSHExpiryAndStartupClear(t *testing.T) {
	rig := newTestRig(t)
	hooks := enableSSH(t, rig)
	key := testSSHKey(t)
	g, err := rig.agent.caps.validateAndBuildSSH(sshReq(rig, key), "oz-phone-passkey", rig.agent.cfg.NodeName, "oz", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := rig.agent.issueSSHGrant(g, "oz-phone-passkey", nil); err != nil {
		t.Fatal(err)
	}
	if len(managedLines(t, rig)) != 1 {
		t.Fatal("line not written")
	}
	// second issuance while live refuses at the store too.
	g2, _ := rig.agent.caps.validateAndBuildSSH(sshReq(rig, testSSHKey(t)), "oz-phone-passkey", rig.agent.cfg.NodeName, "oz", time.Now())
	if err := rig.agent.issueSSHGrant(g2, "oz-phone-passkey", nil); err == nil {
		t.Fatal("second live ssh grant issued")
	}
	// expire it: sweeper path removes line, kills, audits.
	rig.agent.ssh.mu.Lock()
	rig.agent.ssh.grants[g.ID].ExpiresAt = time.Now().Add(-time.Minute)
	rig.agent.ssh.mu.Unlock()
	rig.agent.expireSSHIfNeeded(time.Now())
	if rig.agent.liveSSHGrant() != nil || len(managedLines(t, rig)) != 0 {
		t.Fatal("expiry left grant or line behind")
	}
	if len(hooks.kills) != 1 {
		t.Fatalf("expiry kills: %v", hooks.kills)
	}
	if !hasAuditEvent(auditEvents(t, rig), "ssh_grant_expired") {
		t.Fatal("expiry not audited")
	}
	// startup clear: a stale line from a previous boot is removed
	// by constructing a fresh agent over the same config.
	stale := sshAuthorizedKeysLine(g)
	if err := os.WriteFile(rig.agent.sshManagedFile(), []byte(stale+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	restarted := newAgent(rig.agent.cfg, rig.agent.policy, rig.agent.audit)
	if lines := managedLines(t, rig); len(lines) != 0 {
		t.Fatalf("startup left stale lines: %v", lines)
	}
	if restarted.liveSSHGrant() != nil {
		t.Fatal("restarted agent has a live ssh grant")
	}
	if !hasAuditEvent(auditEvents(t, rig), "ssh_managed_cleared") {
		t.Fatal("startup clear not audited")
	}
}

func TestSSHSessionLogPolling(t *testing.T) {
	rig := newTestRig(t)
	hooks := enableSSH(t, rig)
	key := testSSHKey(t)
	g, err := rig.agent.caps.validateAndBuildSSH(sshReq(rig, key), "oz-phone-passkey", rig.agent.cfg.NodeName, "oz", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := rig.agent.issueSSHGrant(g, "oz-phone-passkey", nil); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	hooks.events = []sshLogEvent{
		{Kind: "connect", User: "oz", Source: "100.64.1.2", Port: 51234, Fingerprint: g.fingerprint(), At: now},
		{Kind: "connect", User: "oz", Source: "100.64.1.3", Port: 51235, Fingerprint: "SHA256:someoneelse", At: now},
		{Kind: "disconnect", User: "oz", Source: "100.64.1.2", Port: 51234, At: now.Add(time.Minute)},
		{Kind: "disconnect", User: "oz", Source: "100.64.9.9", Port: 51999, At: now.Add(time.Minute)},
	}
	rig.agent.pollSSHLogOnce(g)
	rig.agent.pollSSHLogOnce(g) // dedupe: no double audit
	entries := auditEvents(t, rig)
	if n := countAuditEvent(entries, "ssh_session_connected"); n != 1 {
		t.Fatalf("connect audits = %d, want 1", n)
	}
	if n := countAuditEvent(entries, "ssh_session_disconnected"); n != 1 {
		t.Fatalf("disconnect audits = %d, want 1", n)
	}
}

func TestSSHLogParsing(t *testing.T) {
	at := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	ev, ok := parseSSHLogLine("Accepted publickey for oz from 100.64.1.2 port 51234 ssh2: ED25519 SHA256:abcDEF123+/=", at)
	if !ok || ev.Kind != "connect" || ev.User != "oz" || ev.Port != 51234 || ev.Fingerprint != "SHA256:abcDEF123+/=" {
		t.Fatalf("connect parse: %+v %v", ev, ok)
	}
	ev, ok = parseSSHLogLine("Disconnected from user oz 100.64.1.2 port 51234", at)
	if !ok || ev.Kind != "disconnect" || ev.Port != 51234 {
		t.Fatalf("disconnect parse: %+v %v", ev, ok)
	}
	if _, ok := parseSSHLogLine("Failed password for oz from 1.2.3.4 port 22 ssh2", at); ok {
		t.Fatal("failed password parsed as session event")
	}
	wevt := "Event[0]:\n  Log Name: OpenSSH/Operational\n  Date: 2026-12-18T12:00:00.000\n  Event ID: 4\n  Description:\nAccepted publickey for oz from 100.64.1.2 port 51234 ssh2: ED25519 SHA256:abc\n"
	events := parseWevtutilText(wevt)
	if len(events) != 1 || events[0].Kind != "connect" || events[0].Port != 51234 {
		t.Fatalf("wevtutil parse: %+v", events)
	}
}

func TestSSHRevokeAllAndAdmin(t *testing.T) {
	rig := newTestRig(t)
	hooks := enableSSH(t, rig)
	auth := newTestAuthenticator(t, -7)
	enrollKey(t, rig, auth, "phone")
	key := testSSHKey(t)
	g, err := rig.agent.caps.validateAndBuildSSH(sshReq(rig, key), "oz-phone-passkey", rig.agent.cfg.NodeName, "oz", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := rig.agent.issueSSHGrant(g, "oz-phone-passkey", nil); err != nil {
		t.Fatal(err)
	}
	// admin list shows it; admin revoke by id ends it.
	admin := &adminServer{agent: rig.agent}
	resp := admin.dispatch(adminRequest{Op: "list"})
	if resp.SSHGrant == nil || resp.SSHGrant.ID != g.ID {
		t.Fatalf("admin list ssh: %+v", resp.SSHGrant)
	}
	resp = admin.dispatch(adminRequest{Op: "revoke", ID: g.ID})
	if !resp.OK || len(managedLines(t, rig)) != 0 {
		t.Fatalf("admin revoke ssh: %+v", resp)
	}
	// signed revoke-all ends a fresh grant too.
	g2, _ := rig.agent.caps.validateAndBuildSSH(sshReq(rig, testSSHKey(t)), "oz-phone-passkey", rig.agent.cfg.NodeName, "oz", time.Now())
	if err := rig.agent.issueSSHGrant(g2, "oz-phone-passkey", nil); err != nil {
		t.Fatal(err)
	}
	nonce, _ := randomBytes(16)
	issuedAt := time.Now().UTC().Truncate(time.Second)
	challenge := challengeFor(revokeCanonicalBytes(rig.agent.cfg.NodeName, issuedAt), nonce, rig.agent.cfg.NodeName)
	a := auth.assertion(t, challenge)
	result, err := rig.agent.processSignedMessage(signedMessage{
		Kind: "revoke_all", NodeID: rig.agent.cfg.NodeName,
		IssuedAt: issuedAt.Format(time.RFC3339), Nonce: b64urlEncode(nonce),
		Assertion: &a,
	}, "relay")
	if err != nil {
		t.Fatalf("signed revoke-all: %v", err)
	}
	if result["revoked_ssh"] != g2.ID || rig.agent.liveSSHGrant() != nil ||
		len(managedLines(t, rig)) != 0 {
		t.Fatalf("revoke-all ssh result: %v", result)
	}
	if len(hooks.kills) != 2 {
		t.Fatalf("kills: %v", hooks.kills)
	}
	// local revoke-all likewise.
	g3, _ := rig.agent.caps.validateAndBuildSSH(sshReq(rig, testSSHKey(t)), "oz-phone-passkey", rig.agent.cfg.NodeName, "oz", time.Now())
	if err := rig.agent.issueSSHGrant(g3, "oz-phone-passkey", nil); err != nil {
		t.Fatal(err)
	}
	resp = admin.dispatch(adminRequest{Op: "revoke_all"})
	if !resp.OK || rig.agent.liveSSHGrant() != nil || len(managedLines(t, rig)) != 0 {
		t.Fatalf("local revoke-all ssh: %+v", resp)
	}
}

func TestSSHIntentPickup(t *testing.T) {
	fake := newIntentFakeRelay()
	rig, _, auth := newIntentRig(t, fake)
	enableSSH(t, rig)
	key := testSSHKey(t)
	now := time.Now()
	mkIntent := func(id string, request map[string]any) map[string]any {
		return map[string]any{
			"intent_id": id, "kind": "ssh", "request": request,
			"created_at": now.UTC().Format(time.RFC3339),
			"expires_at": now.Add(10 * time.Minute).UTC().Format(time.RFC3339),
			"status":     "queued",
		}
	}
	// invalid: unknown field refuses permanently.
	fake.addIntent(mkIntent("intent-ssh-bad", map[string]any{
		"public_key": key, "cwd": rig.root, "reason": "x", "ttl_seconds": 3600, "shell": "rm",
	}))
	driveIntentCycles(t, rig, "bad ssh intent completed", func() bool {
		return len(fake.completionAttempts("intent-ssh-bad")) >= 1
	})
	if c := fake.completionAttempts("intent-ssh-bad")[0]; c["status"] != "refused" {
		t.Fatalf("bad ssh intent completion: %v", c)
	}
	// valid intent claims, approves, completes; key authorized.
	fake.addIntent(mkIntent("intent-ssh-ok", map[string]any{
		"public_key": key, "cwd": rig.root, "reason": "intent ssh session", "ttl_seconds": 3600,
	}))
	driveIntentCycles(t, rig, "ssh intent claimed", func() bool {
		return len(fake.claimAttempts("intent-ssh-ok")) >= 1
	})
	pending := rig.agent.approve.firstSignable()
	if pending == nil || pending.kind != "ssh" || pending.intentID != "intent-ssh-ok" {
		t.Fatalf("pending after ssh claim: %+v", pending)
	}
	var signed sshGrant
	if err := json.Unmarshal(pending.ssh.canonicalBytes(), &signed); err != nil {
		t.Fatal(err)
	}
	if _, err := rig.agent.processSignedMessage(sshMessage(t, rig, auth, &signed), "relay"); err != nil {
		t.Fatalf("ssh intent approval: %v", err)
	}
	driveIntentCycles(t, rig, "ssh intent completed", func() bool {
		return len(fake.completionAttempts("intent-ssh-ok")) >= 1
	})
	c := fake.completionAttempts("intent-ssh-ok")[0]
	if c["status"] != "approved" || !strings.Contains(c["detail"].(string), "ssh grant issued") {
		t.Fatalf("ssh intent completion: %v", c)
	}
	if len(managedLines(t, rig)) != 1 {
		t.Fatal("ssh intent approval did not authorize the key")
	}
}

func TestServiceListFilterAndStartType(t *testing.T) {
	rig := newTestRig(t)
	out, _, err := rig.agent.callTool(context.Background(), "service_list", map[string]any{"limit": float64(5)})
	if err != nil {
		t.Skipf("service_list unavailable here: %v", err)
	}
	svcs := out.(map[string]any)["services"].([]serviceInfo)
	if len(svcs) == 0 {
		t.Skip("no services listed")
	}
	// exact name filter reaches a service regardless of cap.
	target := svcs[len(svcs)-1].Name
	out, _, err = rig.agent.callTool(context.Background(), "service_list",
		map[string]any{"name": strings.ToUpper(target)})
	if err != nil {
		t.Fatal(err)
	}
	got := out.(map[string]any)["services"].([]serviceInfo)
	if len(got) != 1 || got[0].Name != target {
		t.Fatalf("name filter for %s: %+v", target, got)
	}
	// start_type is populated on this platform for at least the
	// filtered service or some service in a wider list.
	out, _, _ = rig.agent.callTool(context.Background(), "service_list", map[string]any{"limit": float64(1000)})
	anyStartType := false
	for _, s := range out.(map[string]any)["services"].([]serviceInfo) {
		if s.StartType != "" {
			anyStartType = true
		}
	}
	if !anyStartType {
		t.Fatal("no service carries start_type")
	}
	// name_contains substring.
	out, _, err = rig.agent.callTool(context.Background(), "service_list",
		map[string]any{"name_contains": "ssh", "limit": float64(1000)})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range out.(map[string]any)["services"].([]serviceInfo) {
		if !strings.Contains(strings.ToLower(s.Name+s.DisplayName), "ssh") {
			t.Fatalf("name_contains leaked %s", s.Name)
		}
	}
}
