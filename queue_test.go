package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// phase 3.6 queue + cap override gate tests (spec section 5,
// oz ruling Dec 23, 2026). authenticator is generated keys,
// managed ssh file is a temp file; nothing touches a real
// sshd, phone, relay, or live grant.

func TestCapOverrideCanonicalFixtures(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "canonical-fixtures.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fx struct {
		Override []struct {
			Name            string      `json:"name"`
			CapOverride     capOverride `json:"cap_override"`
			CanonicalBytes  string      `json:"canonical_bytes"`
			CanonicalSHA256 string      `json:"canonical_sha256"`
			NonceB64URL     string      `json:"nonce_b64url"`
			NodeID          string      `json:"node_id"`
			ChallengeB64URL string      `json:"challenge_b64url"`
		} `json:"cap_override_vectors"`
		Cancel []struct {
			Name            string `json:"name"`
			RequestID       string `json:"request_id"`
			IssuedAt        string `json:"issued_at"`
			NodeID          string `json:"node_id"`
			CanonicalBytes  string `json:"canonical_bytes"`
			CanonicalSHA256 string `json:"canonical_sha256"`
			NonceB64URL     string `json:"nonce_b64url"`
			ChallengeB64URL string `json:"challenge_b64url"`
		} `json:"cancel_vectors"`
	}
	if err := json.Unmarshal(data, &fx); err != nil {
		t.Fatal(err)
	}
	if len(fx.Override) < 2 || len(fx.Cancel) < 1 {
		t.Fatalf("fixture vectors: override=%d cancel=%d", len(fx.Override), len(fx.Cancel))
	}
	for _, v := range fx.Override {
		canonical := v.CapOverride.canonicalBytes()
		if string(canonical) != v.CanonicalBytes {
			t.Fatalf("%s canonical:\n got %s\nwant %s", v.Name, canonical, v.CanonicalBytes)
		}
		sum := sha256.Sum256(canonical)
		if hex.EncodeToString(sum[:]) != v.CanonicalSHA256 {
			t.Fatalf("%s canonical hash mismatch", v.Name)
		}
		nonce, err := b64urlDecode(v.NonceB64URL)
		if err != nil {
			t.Fatal(err)
		}
		if got := b64urlEncode(challengeFor(canonical, nonce, v.NodeID)); got != v.ChallengeB64URL {
			t.Fatalf("%s challenge: got %s want %s", v.Name, got, v.ChallengeB64URL)
		}
		// alphabetical keys, exactly the contracted field set.
		var fields map[string]any
		if err := json.Unmarshal(canonical, &fields); err != nil {
			t.Fatal(err)
		}
		if len(fields) != 7 {
			t.Fatalf("%s canonical fields: %v", v.Name, fields)
		}
	}
	for _, v := range fx.Cancel {
		issuedAt, err := time.Parse(time.RFC3339, v.IssuedAt)
		if err != nil {
			t.Fatal(err)
		}
		canonical := cancelCanonicalBytes(v.RequestID, v.NodeID, issuedAt)
		if string(canonical) != v.CanonicalBytes {
			t.Fatalf("%s canonical:\n got %s\nwant %s", v.Name, canonical, v.CanonicalBytes)
		}
		nonce, _ := b64urlDecode(v.NonceB64URL)
		if got := b64urlEncode(challengeFor(canonical, nonce, v.NodeID)); got != v.ChallengeB64URL {
			t.Fatalf("%s challenge mismatch", v.Name)
		}
	}
}

func assertBlockedBy(t *testing.T, entry map[string]any, wantReason, wantRequestID, wantKind string) map[string]any {
	t.Helper()
	if entry["blocked_reason"] != wantReason {
		t.Fatalf("blocked_reason = %v, want %s (entry %v)", entry["blocked_reason"], wantReason, entry)
	}
	by, ok := entry["blocked_by"].(map[string]any)
	if !ok {
		t.Fatalf("blocked_by = %v, want object (entry %v)", entry["blocked_by"], entry)
	}
	for _, key := range []string{"request_id", "kind", "purpose", "expires_at"} {
		if _, present := by[key]; !present {
			t.Fatalf("blocked_by missing %s: %v", key, by)
		}
	}
	if by["request_id"] != wantRequestID || by["kind"] != wantKind {
		t.Fatalf("blocked_by = %v, want request_id %s kind %s", by, wantRequestID, wantKind)
	}
	if by["purpose"] == nil || by["purpose"] == "" || by["expires_at"] == nil || by["expires_at"] == "" {
		t.Fatalf("blocked_by purpose/expires_at empty: %v", by)
	}
	return by
}

func grantReq(rig *testRig, reason string) grantRequest {
	return grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, TTLSeconds: 3600, Reason: reason}
}

func TestProposalQueueFIFOAndPromotion(t *testing.T) {
	rig := newTestRig(t)
	auth := newTestAuthenticator(t, -7)
	enrollKey(t, rig, auth, "phone")
	base := time.Now().UTC().Truncate(time.Second)
	rig.agent.approve.now = func() time.Time { return base }

	first := propose(t, rig, grantReq(rig, "first"))
	if first["status"] != "pending" || first["nonce_b64url"] == nil {
		t.Fatalf("first view: %v", first)
	}
	resetProposalRate(rig)
	second := propose(t, rig, grantReq(rig, "second"))
	if second["status"] != "queued" || second["position"] != 1 || second["nonce_b64url"] != nil || second["challenge_b64url"] != nil {
		t.Fatalf("second view: %v", second)
	}
	assertBlockedBy(t, second, blockedSignable, first["request_id"].(string), "grant")
	queuedEntries := second["queue"].(map[string]any)["queued"].([]map[string]any)
	if len(queuedEntries) != 1 {
		t.Fatalf("queued entries: %v", queuedEntries)
	}
	assertBlockedBy(t, queuedEntries[0], blockedSignable, first["request_id"].(string), "grant")
	if st := rig.agent.proposalStatus(second["request_id"].(string)); st["status"] != "queued" {
		t.Fatalf("queued status: %v", st)
	}
	// fill to 8 queued; the 10th proposal refuses queue-full.
	for i := 0; i < 7; i++ {
		resetProposalRate(rig)
		propose(t, rig, grantReq(rig, "filler"))
	}
	resetProposalRate(rig)
	if _, err := rig.agent.proposeGrant(grantReq(rig, "overflow")); err == nil ||
		!strings.Contains(err.Error(), "queue full") {
		t.Fatalf("overflow proposal: %v", err)
	}
	// cancel a queued entry; signable cannot be caller-cancelled.
	if _, err := rig.agent.cancelQueuedProposal(first["request_id"].(string), "nope"); err == nil {
		t.Fatal("signable proposal caller-cancelled")
	}
	cancelled, err := rig.agent.cancelQueuedProposal(second["request_id"].(string), "changed my mind")
	if err != nil || cancelled["status"] != "cancelled" {
		t.Fatalf("cancel queued: %v %v", cancelled, err)
	}
	if st := rig.agent.proposalStatus(second["request_id"].(string)); st["status"] != "cancelled" {
		t.Fatalf("cancelled status: %v", st)
	}
	// drain the fillers so promotion is observable.
	for len(rig.agent.approve.queue) > 0 {
		id := rig.agent.approve.queue[0].requestID
		if _, err := rig.agent.cancelQueuedProposal(id, "drain"); err != nil {
			t.Fatal(err)
		}
	}
	resetProposalRate(rig)
	third := propose(t, rig, grantReq(rig, "third"))
	// 10 minutes pass in queue; approving first promotes third
	// with a fresh nonce, fresh 15m signable ttl, and a grant
	// clock that starts at promotion, not queue time.
	rig.agent.approve.now = func() time.Time { return base.Add(10 * time.Minute) }
	pending := rig.agent.approve.pending
	signed := cloneGrant(pending.grant)
	if _, err := rig.agent.processSignedMessage(approvalMessage(t, rig, auth, signed), "relay"); err != nil {
		t.Fatal(err)
	}
	promoted := rig.agent.approve.pending
	if promoted == nil || promoted.requestID != third["request_id"] {
		t.Fatalf("promoted: %+v", promoted)
	}
	if len(promoted.nonce) != 16 || b64urlEncode(promoted.nonce) == first["nonce_b64url"] {
		t.Fatal("promotion did not mint a fresh nonce")
	}
	if !promoted.expiresAt.Equal(base.Add(25 * time.Minute)) {
		t.Fatalf("signable expiry = %s, want promotion+15m", promoted.expiresAt)
	}
	if !promoted.grant.IssuedAt.Equal(base.Add(10*time.Minute)) ||
		!promoted.grant.ExpiresAt.Equal(base.Add(70*time.Minute)) {
		t.Fatalf("grant clock not rebuilt at promotion: %s..%s", promoted.grant.IssuedAt, promoted.grant.ExpiresAt)
	}
	entries := auditEvents(t, rig)
	for _, ev := range []string{"proposal_queued", "proposal_promoted", "proposal_cancelled"} {
		if !hasAuditEvent(entries, ev) {
			t.Fatalf("audit missing %s", ev)
		}
	}
}

func TestQueueDenialCooldownAndExpiry(t *testing.T) {
	rig := newTestRig(t)
	auth := newTestAuthenticator(t, -7)
	enrollKey(t, rig, auth, "phone")
	base := time.Now().UTC().Truncate(time.Second)
	now := base
	rig.agent.approve.now = func() time.Time { return now }

	propose(t, rig, grantReq(rig, "first"))
	resetProposalRate(rig)
	second := propose(t, rig, grantReq(rig, "second"))
	// denial: cooldown applies at signing time — the queued
	// head does not promote until the 60s rung ends.
	if _, err := rig.agent.processSignedMessage(denialMessage(t, rig, auth, "no"), "relay"); err != nil {
		t.Fatal(err)
	}
	st := rig.agent.proposalStatus(second["request_id"].(string))
	if st["status"] != "blocked" {
		t.Fatalf("head during cooldown: %v", st)
	}
	by := assertBlockedBy(t, st, blockedOnCooldown, rig.agent.approve.outcome.requestID, "grant")
	if by["purpose"] != "first" || by["expires_at"] != base.Add(60*time.Second).UTC().Format(time.RFC3339) {
		t.Fatalf("cooldown blocked_by: %v", by)
	}
	cooldownQueued := st["queue"].(map[string]any)["queued"].([]map[string]any)
	assertBlockedBy(t, cooldownQueued[0], blockedOnCooldown, rig.agent.approve.outcome.requestID, "grant")
	now = base.Add(61 * time.Second)
	if st := rig.agent.proposalStatus(second["request_id"].(string)); st["status"] != "pending" {
		t.Fatalf("head after cooldown: %v", st)
	}
	// queued expiry: queue one behind, wait past 4h; both the
	// signable (15m) and the queued (4h) lapse, queued outcome
	// names the queue wait.
	resetProposalRate(rig)
	third := propose(t, rig, grantReq(rig, "third"))
	now = base.Add(4*time.Hour + 2*time.Minute)
	if st := rig.agent.proposalStatus(third["request_id"].(string)); st["status"] != "expired" ||
		!strings.Contains(st["detail"].(string), "queued") {
		t.Fatalf("queued expiry status: %v", st)
	}
	if rig.agent.approve.pending != nil || len(rig.agent.approve.queue) != 0 {
		t.Fatal("expiry left proposal state behind")
	}
}

func overrideMessage(t *testing.T, rig *testRig, auth *testAuthenticator, ov *capOverride) signedMessage {
	t.Helper()
	nonce, err := randomBytes(16)
	if err != nil {
		t.Fatal(err)
	}
	challenge := challengeFor(ov.canonicalBytes(), nonce, rig.agent.cfg.NodeName)
	a := auth.assertion(t, challenge)
	// live page contract: {kind:"cap_override", cap_override,
	// nonce, assertion} — no top-level request_id.
	return signedMessage{Kind: "cap_override", CapOverride: ov, Nonce: b64urlEncode(nonce), Assertion: &a}
}

func approveSSHProposal(t *testing.T, rig *testRig, auth *testAuthenticator) map[string]any {
	t.Helper()
	pending := rig.agent.approve.pending
	if pending == nil || pending.kind != "ssh" {
		t.Fatalf("approveSSHProposal with pending %+v", pending)
	}
	signed := *pending.ssh
	result, err := rig.agent.processSignedMessage(sshMessage(t, rig, auth, &signed), "relay")
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestSSHCapBlockedOverrideAdmission(t *testing.T) {
	rig := newTestRig(t)
	hooks := enableSSH(t, rig)
	auth := newTestAuthenticator(t, -7)
	enrollKey(t, rig, auth, "phone")

	resetProposalRate(rig)
	if _, err := rig.agent.proposeSSH(sshReq(rig, testSSHKey(t))); err != nil {
		t.Fatal(err)
	}
	first := approveSSHProposal(t, rig, auth)
	firstGrantID := first["grant_id"].(string)

	// second ssh queues blocked-on-cap; a grant behind it waits fifo.
	resetProposalRate(rig)
	blocked := func() map[string]any {
		view, err := rig.agent.proposeSSH(sshReq(rig, testSSHKey(t)))
		if err != nil {
			t.Fatal(err)
		}
		return view
	}()
	if blocked["status"] != "blocked" {
		t.Fatalf("blocked view: %v", blocked)
	}
	by := assertBlockedBy(t, blocked, blockedOnCap, firstGrantID, "ssh")
	if by["purpose"] != "sequential debug session" {
		t.Fatalf("cap blocked_by: %v", by)
	}
	blockedID := blocked["request_id"].(string)
	resetProposalRate(rig)
	behind := propose(t, rig, grantReq(rig, "behind ssh"))
	if behind["status"] != "queued" || behind["position"] != 2 {
		t.Fatalf("behind view: %v", behind)
	}
	assertBlockedBy(t, behind, blockedQueuedAhead, blocked["request_id"].(string), "ssh")
	behindQueued := behind["queue"].(map[string]any)["queued"].([]map[string]any)
	if len(behindQueued) != 2 {
		t.Fatalf("queued entries: %v", behindQueued)
	}
	assertBlockedBy(t, behindQueued[0], blockedOnCap, firstGrantID, "ssh")
	assertBlockedBy(t, behindQueued[1], blockedQueuedAhead, blocked["request_id"].(string), "ssh")

	now := time.Now().UTC().Truncate(time.Second)
	mkOverride := func(id, admit string, max int, issued, expires time.Time) *capOverride {
		return &capOverride{
			Action: "cap_override", AdmitRequestID: admit, ID: id,
			IssuedAt: issued, ExpiresAt: expires, MaxLiveSSH: max,
			NodeID: rig.agent.cfg.NodeName,
		}
	}
	// refusals: wrong admit target, max out of range, stale.
	for name, ov := range map[string]*capOverride{
		"wrong admit": mkOverride("ov-wrong", behind["request_id"].(string), 2, now, now.Add(time.Hour)),
		"max 1":       mkOverride("ov-max1", blockedID, 1, now, now.Add(time.Hour)),
		"max 257":     mkOverride("ov-max257", blockedID, 257, now, now.Add(time.Hour)),
		"stale":       mkOverride("ov-stale", blockedID, 2, now.Add(-time.Hour), now.Add(time.Hour)),
		"too long":    mkOverride("ov-long", blockedID, 2, now, now.Add(5*time.Hour)),
	} {
		if _, err := rig.agent.processSignedMessage(overrideMessage(t, rig, auth, ov), "relay"); err == nil {
			t.Fatalf("override %s accepted", name)
		}
	}
	if rig.agent.approve.pending != nil {
		t.Fatal("refused override admitted a proposal")
	}

	// valid override admits the blocked head; admission is not
	// approval — no key line until the proposal's own signature.
	ov := mkOverride("ov-good", blockedID, 2, now, now.Add(2*time.Hour))
	result, err := rig.agent.processSignedMessage(overrideMessage(t, rig, auth, ov), "relay")
	if err != nil {
		t.Fatal(err)
	}
	if result["status"] != "admitted" || result["request_id"] != blockedID || result["nonce_b64url"] == nil {
		t.Fatalf("admission result: %v", result)
	}
	if lines := managedLines(t, rig); len(lines) != 1 {
		t.Fatalf("admission authorized a key: %v", lines)
	}
	queue := result["queue"].(map[string]any)
	if queue["max_live_ssh"] != 2 || queue["cap_override"] == nil {
		t.Fatalf("queue state after override: %v", queue)
	}
	// replay of the same override id refuses.
	if _, err := rig.agent.processSignedMessage(overrideMessage(t, rig, auth, ov), "relay"); err == nil {
		t.Fatal("replayed override accepted")
	}

	second := approveSSHProposal(t, rig, auth)
	secondGrantID := second["grant_id"].(string)
	if got := len(rig.agent.liveSSHGrants()); got != 2 {
		t.Fatalf("live ssh grants = %d, want 2", got)
	}
	if lines := managedLines(t, rig); len(lines) != 2 {
		t.Fatalf("managed lines: %v", lines)
	}
	// the grant behind promoted once the ssh proposal resolved.
	if st := rig.agent.proposalStatus(behind["request_id"].(string)); st["status"] != "pending" {
		t.Fatalf("behind after admission approval: %v", st)
	}

	// scoped revoke: grant_id required with two live; revoking
	// the first leaves the second's line and session alone.
	if _, _, err := rig.agent.callTool(context.Background(), "ssh_revoke",
		map[string]any{"confirm": true, "reason": "done"}); err == nil {
		t.Fatal("ssh_revoke without grant_id accepted with two live")
	}
	// attribute a connect to the first grant; kill must be
	// scoped to its port, never blunt.
	var firstGrant *sshGrant
	for _, g := range rig.agent.liveSSHGrants() {
		if g.ID == firstGrantID {
			firstGrant = g
		}
	}
	hooks.events = []sshLogEvent{
		{Kind: "connect", User: "oz", Source: "100.64.1.2", Port: 51234, Fingerprint: firstGrant.fingerprint(), At: time.Now()},
	}
	rig.agent.pollSSHLogOnce(firstGrant)
	var killBlunt bool
	var killPorts []int
	origHook := rig.agent.sshKillHook
	rig.agent.sshKillHook = func(g *sshGrant, blunt bool, ports []int) (sshKillResult, error) {
		killBlunt, killPorts = blunt, ports
		return origHook(g, blunt, ports)
	}
	out, _, err := rig.agent.callTool(context.Background(), "ssh_revoke",
		map[string]any{"grant_id": firstGrantID, "confirm": true, "reason": "first done"})
	if err != nil {
		t.Fatal(err)
	}
	if out.(map[string]any)["grant_id"] != firstGrantID || killBlunt || len(killPorts) != 1 || killPorts[0] != 51234 {
		t.Fatalf("scoped revoke: out=%v blunt=%v ports=%v", out, killBlunt, killPorts)
	}
	live := rig.agent.liveSSHGrants()
	if len(live) != 1 || live[0].ID != secondGrantID {
		t.Fatalf("live after scoped revoke: %v", live)
	}
	lines := managedLines(t, rig)
	if len(lines) != 1 || !strings.Contains(lines[0], secondGrantID) {
		t.Fatalf("lines after scoped revoke: %v", lines)
	}
	// live fell back to 1, but the signed raise lasts until
	// its expiry (oz defect Dec 24, 2026): cap stays 2 and
	// the override stays live.
	if capNow := rig.agent.sshEffectiveCap(time.Now()); capNow != 2 {
		t.Fatalf("cap after fall-back = %d, want 2 until override expiry", capNow)
	}
	if st := rig.agent.proposalStatus(""); st["queue"].(map[string]any)["cap_override"] == nil {
		t.Fatalf("cap_override ended early: %v", st["queue"])
	}
	entries := auditEvents(t, rig)
	for _, ev := range []string{"cap_override_issued", "proposal_admitted_by_override", "cap_override_refused"} {
		if !hasAuditEvent(entries, ev) {
			t.Fatalf("audit missing %s", ev)
		}
	}
}

func TestCapOverrideExpiryDemotesAndDenialKeepsCap(t *testing.T) {
	rig := newTestRig(t)
	enableSSH(t, rig)
	auth := newTestAuthenticator(t, -7)
	enrollKey(t, rig, auth, "phone")
	base := time.Now().UTC().Truncate(time.Second)
	now := base
	rig.agent.approve.now = func() time.Time { return now }

	resetProposalRate(rig)
	if _, err := rig.agent.proposeSSH(sshReq(rig, testSSHKey(t))); err != nil {
		t.Fatal(err)
	}
	approveSSHProposal(t, rig, auth)
	resetProposalRate(rig)
	blocked, err := rig.agent.proposeSSH(sshReq(rig, testSSHKey(t)))
	if err != nil {
		t.Fatal(err)
	}
	blockedID := blocked["request_id"].(string)
	ov := &capOverride{
		Action: "cap_override", AdmitRequestID: blockedID, ID: "ov-short",
		IssuedAt: base, ExpiresAt: base.Add(2 * time.Minute), MaxLiveSSH: 2,
		NodeID: rig.agent.cfg.NodeName,
	}
	if _, err := rig.agent.processSignedMessage(overrideMessage(t, rig, auth, ov), "relay"); err != nil {
		t.Fatal(err)
	}
	if rig.agent.approve.pending == nil {
		t.Fatal("override did not admit")
	}
	// override lapses before approval: demote to blocked head,
	// nonce invalidated, cap back to 1, live grant untouched.
	now = base.Add(3 * time.Minute)
	st := rig.agent.proposalStatus(blockedID)
	if st["status"] != "blocked" || st["blocked_reason"] != blockedOnCap {
		t.Fatalf("after override expiry: %v", st)
	}
	if len(rig.agent.liveSSHGrants()) != 1 {
		t.Fatal("override expiry killed a live grant")
	}
	if rig.agent.sshEffectiveCap(now) != 1 {
		t.Fatal("cap did not return on override expiry")
	}
	if !hasAuditEvent(auditEvents(t, rig), "proposal_demoted") {
		t.Fatal("demotion not audited")
	}

	// fresh override, then denial of the admitted proposal:
	// the signed raise stands until its expiry regardless
	// (oz defect Dec 24, 2026).
	ov2 := &capOverride{
		Action: "cap_override", AdmitRequestID: blockedID, ID: "ov-denied",
		IssuedAt: now, ExpiresAt: now.Add(time.Hour), MaxLiveSSH: 3,
		NodeID: rig.agent.cfg.NodeName,
	}
	if _, err := rig.agent.processSignedMessage(overrideMessage(t, rig, auth, ov2), "relay"); err != nil {
		t.Fatal(err)
	}
	if _, err := rig.agent.processSignedMessage(denialMessage(t, rig, auth, "not this one"), "relay"); err != nil {
		t.Fatal(err)
	}
	if rig.agent.sshEffectiveCap(now) != 3 {
		t.Fatal("cap ended early after admitted denial")
	}
	if st := rig.agent.proposalStatus(blockedID); st["status"] != "denied" {
		t.Fatalf("denied status: %v", st)
	}
	// past the denial cooldown, ssh proposals are signable
	// under the raised cap with no fresh override: live
	// 1 -> 2 -> 3, then the next blocks at cap 3.
	now = now.Add(61 * time.Second)
	for live := 2; live <= 3; live++ {
		resetProposalRate(rig)
		view, err := rig.agent.proposeSSH(sshReq(rig, testSSHKey(t)))
		if err != nil {
			t.Fatal(err)
		}
		if view["status"] != "pending" {
			t.Fatalf("ssh under raised cap after denial: %v", view)
		}
		approveSSHProposal(t, rig, auth)
		if got := len(rig.agent.liveSSHGrants()); got != live {
			t.Fatalf("live = %d, want %d", got, live)
		}
	}
	resetProposalRate(rig)
	blocked3, err := rig.agent.proposeSSH(sshReq(rig, testSSHKey(t)))
	if err != nil {
		t.Fatal(err)
	}
	if blocked3["status"] != "blocked" {
		t.Fatalf("ssh at raised cap 3: %v", blocked3)
	}
	// a fresh override supersedes the live one to raise
	// further, even though its admitted proposal was denied.
	ov3 := &capOverride{
		Action: "cap_override", AdmitRequestID: blocked3["request_id"].(string), ID: "ov-supersede-after-denial",
		IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute), MaxLiveSSH: 4,
		NodeID: rig.agent.cfg.NodeName,
	}
	if _, err := rig.agent.processSignedMessage(overrideMessage(t, rig, auth, ov3), "relay"); err != nil {
		t.Fatal(err)
	}
	approveSSHProposal(t, rig, auth)
	if got := len(rig.agent.liveSSHGrants()); got != 4 {
		t.Fatalf("live after supersede = %d, want 4", got)
	}
	// signed expiry is what ends the raise; live grants run on.
	now = now.Add(11 * time.Minute)
	st = rig.agent.proposalStatus("")
	if rig.agent.sshEffectiveCap(now) != 1 {
		t.Fatal("cap did not return at override expiry")
	}
	if st["queue"].(map[string]any)["cap_override"] != nil {
		t.Fatalf("cap_override past expiry: %v", st["queue"])
	}
	if got := len(rig.agent.liveSSHGrants()); got != 4 {
		t.Fatalf("override expiry killed live grants: %d", got)
	}
}

func TestConcurrentSSHScopedExpiryAndRevokeAll(t *testing.T) {
	rig := newTestRig(t)
	hooks := enableSSH(t, rig)
	auth := newTestAuthenticator(t, -7)
	enrollKey(t, rig, auth, "phone")
	rig.agent.setSSHCapOverride(2, time.Now().Add(time.Hour))

	mk := func() *sshGrant {
		g, err := rig.agent.caps.validateAndBuildSSH(sshReq(rig, testSSHKey(t)), "oz-phone-passkey", rig.agent.cfg.NodeName, "oz", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if err := rig.agent.issueSSHGrant(g, "oz-phone-passkey", nil); err != nil {
			t.Fatal(err)
		}
		return g
	}
	g1 := mk()
	g2 := mk()
	// third over cap refuses at the store.
	g3, _ := rig.agent.caps.validateAndBuildSSH(sshReq(rig, testSSHKey(t)), "oz-phone-passkey", rig.agent.cfg.NodeName, "oz", time.Now())
	if err := rig.agent.issueSSHGrant(g3, "oz-phone-passkey", nil); err == nil {
		t.Fatal("third grant issued over cap 2")
	}
	// scoped expiry with no attributed connect: session left
	// running, audit says so plainly, other grant untouched.
	rig.agent.sshKillHook = nil
	hooks.events = nil
	rig.agent.ssh.mu.Lock()
	rig.agent.ssh.grants[g1.ID].ExpiresAt = time.Now().Add(-time.Minute)
	rig.agent.ssh.mu.Unlock()
	rig.agent.expireSSHIfNeeded(time.Now())
	live := rig.agent.liveSSHGrants()
	if len(live) != 1 || live[0].ID != g2.ID {
		t.Fatalf("live after scoped expiry: %v", live)
	}
	found := false
	for _, e := range auditEvents(t, rig) {
		if e.Event == "ssh_sessions_killed" && e.GrantID == g1.ID &&
			e.Args["attribution"] == "unattributed-left-running" &&
			strings.Contains(e.Reason, "left running") {
			found = true
		}
	}
	if !found {
		t.Fatal("unattributed-left-running audit missing")
	}
	// revoke-all is blunt and cancels the queue too.
	resetProposalRate(rig)
	queued := propose(t, rig, grantReq(rig, "queued at revoke"))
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
		t.Fatal(err)
	}
	if len(rig.agent.liveSSHGrants()) != 0 || len(managedLines(t, rig)) != 0 {
		t.Fatal("revoke-all left ssh state")
	}
	if st := rig.agent.proposalStatus(queued["request_id"].(string)); st["status"] != "revoked" {
		t.Fatalf("queued at revoke-all: %v", st)
	}
	if result["revoked_ssh"] != g2.ID {
		t.Fatalf("revoke-all result: %v", result)
	}
}

func TestQueueStatePayloadShape(t *testing.T) {
	rig := newTestRig(t)
	enableSSH(t, rig)
	auth := newTestAuthenticator(t, -7)
	enrollKey(t, rig, auth, "phone")

	resetProposalRate(rig)
	if _, err := rig.agent.proposeSSH(sshReq(rig, testSSHKey(t))); err != nil {
		t.Fatal(err)
	}
	approveSSHProposal(t, rig, auth)
	resetProposalRate(rig)
	blocked, err := rig.agent.proposeSSH(sshReq(rig, testSSHKey(t)))
	if err != nil {
		t.Fatal(err)
	}
	// blocked-head relay payload: queue state embedded, no nonce.
	work := rig.agent.snapshotRelayWork()
	if work.proposalID != blocked["request_id"] {
		t.Fatalf("snapshot id: %v", work.proposalID)
	}
	payload := work.proposalPayload
	if payload["status"] != "blocked" || payload["nonce_b64url"] != nil ||
		payload["challenge_b64url"] != nil || payload["canonical_bytes"] != nil {
		t.Fatalf("blocked payload signable fields: %v", payload)
	}
	queue, ok := payload["queue"].(map[string]any)
	if !ok {
		t.Fatalf("queue state type: %T", payload["queue"])
	}
	for _, key := range []string{"max_live_ssh", "live_ssh_grants", "signable", "queued", "cap_override"} {
		if _, present := queue[key]; !present {
			t.Fatalf("queue state missing %s: %v", key, queue)
		}
	}
	if queue["max_live_ssh"] != 1 || queue["signable"] != nil || queue["cap_override"] != nil {
		t.Fatalf("queue state: %v", queue)
	}
	live := queue["live_ssh_grants"].([]map[string]any)
	if len(live) != 1 {
		t.Fatalf("live grants: %v", live)
	}
	for _, key := range []string{"id", "purpose", "fingerprint", "expires_at", "user"} {
		if _, present := live[0][key]; !present {
			t.Fatalf("live grant missing %s: %v", key, live[0])
		}
	}
	queued := queue["queued"].([]map[string]any)
	if len(queued) != 1 || queued[0]["blocked_reason"] != blockedOnCap || queued[0]["position"] != 1 {
		t.Fatalf("queued: %v", queued)
	}
	for _, key := range []string{"request_id", "kind", "purpose", "position", "blocked_reason", "blocked_by", "expires_at", "fingerprint"} {
		if _, present := queued[0][key]; !present {
			t.Fatalf("queued entry missing %s: %v", key, queued[0])
		}
	}
	if queued[0]["fingerprint"] == nil || queued[0]["fingerprint"] == "" {
		t.Fatalf("queued ssh fingerprint: %v", queued[0])
	}
	assertBlockedBy(t, queued[0], blockedOnCap, live[0]["id"].(string), "ssh")
	assertBlockedBy(t, payload, blockedOnCap, live[0]["id"].(string), "ssh")
	// json round-trip keeps the contract shape (relay wire).
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if err := json.Unmarshal(data, &wire); err != nil {
		t.Fatal(err)
	}
	wireQueue := wire["queue"].(map[string]any)
	if wireQueue["signable"] != nil || wireQueue["cap_override"] != nil {
		t.Fatalf("wire queue nulls: %v", wireQueue)
	}
}

func TestSignedCancelQueued(t *testing.T) {
	rig := newTestRig(t)
	auth := newTestAuthenticator(t, -7)
	enrollKey(t, rig, auth, "phone")
	propose(t, rig, grantReq(rig, "signable"))
	resetProposalRate(rig)
	queued := propose(t, rig, grantReq(rig, "queued"))
	nonce, _ := randomBytes(16)
	issuedAt := time.Now().UTC().Truncate(time.Second)
	challenge := challengeFor(cancelCanonicalBytes(queued["request_id"].(string), rig.agent.cfg.NodeName, issuedAt), nonce, rig.agent.cfg.NodeName)
	a := auth.assertion(t, challenge)
	result, err := rig.agent.processSignedMessage(signedMessage{
		Kind: "proposal_cancel", RequestID: queued["request_id"].(string),
		NodeID: rig.agent.cfg.NodeName, IssuedAt: issuedAt.Format(time.RFC3339),
		Nonce: b64urlEncode(nonce), Assertion: &a,
	}, "relay")
	if err != nil {
		t.Fatal(err)
	}
	if result["status"] != "cancelled" {
		t.Fatalf("signed cancel: %v", result)
	}
	if st := rig.agent.proposalStatus(queued["request_id"].(string)); st["status"] != "cancelled" {
		t.Fatalf("status: %v", st)
	}
	// replay refuses (burned nonce).
	if _, err := rig.agent.processSignedMessage(signedMessage{
		Kind: "proposal_cancel", RequestID: queued["request_id"].(string),
		NodeID: rig.agent.cfg.NodeName, IssuedAt: issuedAt.Format(time.RFC3339),
		Nonce: b64urlEncode(nonce), Assertion: &a,
	}, "relay"); err == nil {
		t.Fatal("replayed cancel accepted")
	}
}

func TestIntentPickupClaimsIntoQueue(t *testing.T) {
	fake := newIntentFakeRelay()
	rig, script, _ := newIntentRig(t, fake)
	// a signable proposal already occupies the slot; the intent
	// still claims, into the queue.
	propose(t, rig, grantReq(rig, "signable first"))
	resetProposalRate(rig)
	now := time.Now()
	fake.addIntent(intentPayload("intent-queued", probeRequest(rig, script), now, now.Add(10*time.Minute)))
	driveIntentCycles(t, rig, "intent claimed into queue", func() bool {
		return len(fake.claimAttempts("intent-queued")) >= 1
	})
	claims := fake.claimAttempts("intent-queued")
	claim := claims[len(claims)-1]
	if claim["status"] != "queued" || claim["queue_position"] != float64(1) {
		t.Fatalf("claim body: %v", claim)
	}
	requestID := claim["request_id"].(string)
	if st := rig.agent.proposalStatus(requestID); st["status"] != "queued" || st["intent_id"] != "intent-queued" {
		t.Fatalf("queued intent status: %v", st)
	}
	// cancelling the queued intent proposal completes it refused.
	if _, err := rig.agent.cancelQueuedProposal(requestID, "no longer needed"); err != nil {
		t.Fatal(err)
	}
	driveIntentCycles(t, rig, "intent completed refused", func() bool {
		return len(fake.completionAttempts("intent-queued")) >= 1
	})
	done := fake.completionAttempts("intent-queued")[0]
	if done["status"] != "refused" {
		t.Fatalf("completion: %v", done)
	}
}

func TestCapOverrideSupersedeRaisesFurther(t *testing.T) {
	rig := newTestRig(t)
	enableSSH(t, rig)
	auth := newTestAuthenticator(t, -7)
	enrollKey(t, rig, auth, "phone")
	now := time.Now().UTC().Truncate(time.Second)
	admit := func(id string, max int) {
		t.Helper()
		resetProposalRate(rig)
		blocked, err := rig.agent.proposeSSH(sshReq(rig, testSSHKey(t)))
		if err != nil {
			t.Fatal(err)
		}
		if blocked["status"] != "blocked" {
			t.Fatalf("blocked view: %v", blocked)
		}
		ov := &capOverride{
			Action: "cap_override", AdmitRequestID: blocked["request_id"].(string),
			ID: id, IssuedAt: now, ExpiresAt: now.Add(2 * time.Hour),
			MaxLiveSSH: max, NodeID: rig.agent.cfg.NodeName,
		}
		if _, err := rig.agent.processSignedMessage(overrideMessage(t, rig, auth, ov), "relay"); err != nil {
			t.Fatal(err)
		}
		approveSSHProposal(t, rig, auth)
	}
	resetProposalRate(rig)
	if _, err := rig.agent.proposeSSH(sshReq(rig, testSSHKey(t))); err != nil {
		t.Fatal(err)
	}
	approveSSHProposal(t, rig, auth) // live 1, cap 1
	admit("ov-2", 2)                 // live 2, cap 2
	admit("ov-3", 3)                 // supersede: live 3, cap 3
	if got := len(rig.agent.liveSSHGrants()); got != 3 {
		t.Fatalf("live = %d, want 3", got)
	}
	if capNow := rig.agent.sshEffectiveCap(time.Now()); capNow != 3 {
		t.Fatalf("cap = %d, want 3", capNow)
	}
	// fall back to 1 live: the signed raise still stands
	// until its expiry (oz defect Dec 24, 2026).
	for _, g := range rig.agent.liveSSHGrants()[:2] {
		if _, _, err := rig.agent.endSSHGrantByID(g.ID, "revoked", "test", "done", false); err != nil {
			t.Fatal(err)
		}
	}
	rig.agent.promoteQueue()
	if capNow := rig.agent.sshEffectiveCap(time.Now()); capNow != 3 {
		t.Fatalf("cap after fall-back = %d, want 3 until override expiry", capNow)
	}
	// and the next ssh proposal is signable under the raised
	// cap, not blocked-on-cap.
	resetProposalRate(rig)
	next, err := rig.agent.proposeSSH(sshReq(rig, testSSHKey(t)))
	if err != nil {
		t.Fatal(err)
	}
	if next["status"] != "pending" || next["nonce_b64url"] == nil {
		t.Fatalf("next ssh under raised cap: %v", next)
	}
}

// oz defect Dec 24, 2026: "if i have already signed one, it
// shouldn't be taking up a signable slot. it's already been
// signed. it should be in a different slot and the signable
// slot should be free" — and the cap raise oz signed for a
// duration lasts that duration, not until the live count
// falls back to the default.
func TestCapOverridePersistsAndSignableFrees(t *testing.T) {
	rig := newTestRig(t)
	enableSSH(t, rig)
	auth := newTestAuthenticator(t, -7)
	enrollKey(t, rig, auth, "phone")
	now := time.Now().UTC().Truncate(time.Second)

	ssh := func(reason string) map[string]any {
		t.Helper()
		resetProposalRate(rig)
		req := sshReq(rig, testSSHKey(t))
		req.Reason = reason
		view, err := rig.agent.proposeSSH(req)
		if err != nil {
			t.Fatal(err)
		}
		return view
	}
	override := func(id, admit string, max int) {
		t.Helper()
		ov := &capOverride{
			Action: "cap_override", AdmitRequestID: admit, ID: id,
			IssuedAt: now, ExpiresAt: now.Add(2 * time.Hour), MaxLiveSSH: max,
			NodeID: rig.agent.cfg.NodeName,
		}
		if _, err := rig.agent.processSignedMessage(overrideMessage(t, rig, auth, ov), "relay"); err != nil {
			t.Fatal(err)
		}
	}

	first := ssh("first session")
	if first["status"] != "pending" {
		t.Fatalf("first ssh: %v", first)
	}
	firstGrantID := approveSSHProposal(t, rig, auth)["grant_id"].(string)

	second := ssh("second session")
	if second["status"] != "blocked" {
		t.Fatalf("second ssh at cap 1: %v", second)
	}
	assertBlockedBy(t, second, blockedOnCap, firstGrantID, "ssh")
	resetProposalRate(rig)
	behind := propose(t, rig, grantReq(rig, "behind ssh"))
	assertBlockedBy(t, behind, blockedQueuedAhead, second["request_id"].(string), "ssh")

	override("ov-persist", second["request_id"].(string), 2)
	// admitted ssh is signable; the grant behind now waits on
	// the signable slot, named.
	if st := rig.agent.proposalStatus(behind["request_id"].(string)); st["status"] != "queued" {
		t.Fatalf("behind after admission: %v", st)
	} else {
		assertBlockedBy(t, st, blockedSignable, second["request_id"].(string), "ssh")
	}
	approveSSHProposal(t, rig, auth)
	// signing moved second signable -> live grant; the signable
	// slot freed immediately for the queued grant.
	pending := rig.agent.approve.pending
	if pending == nil || pending.requestID != behind["request_id"] {
		t.Fatalf("signable slot did not free on signing: %+v", pending)
	}
	if got := len(rig.agent.liveSSHGrants()); got != 2 {
		t.Fatalf("live = %d, want 2", got)
	}
	signed := cloneGrant(pending.grant)
	if _, err := rig.agent.processSignedMessage(approvalMessage(t, rig, auth, signed), "relay"); err != nil {
		t.Fatal(err)
	}
	if rig.agent.approve.pending != nil {
		t.Fatal("signable slot not empty after grant approval")
	}

	// first grant ends: live falls back to the default cap 1,
	// but the signed raise (max 2, 2h) must not vanish.
	if _, _, err := rig.agent.endSSHGrantByID(firstGrantID, "revoked", "test", "done", false); err != nil {
		t.Fatal(err)
	}
	rig.agent.promoteQueue()
	if capNow := rig.agent.sshEffectiveCap(time.Now()); capNow != 2 {
		t.Fatalf("cap after fall-back = %d, want 2 until signed expiry", capNow)
	}
	// the next ssh proposal is signable under the raised cap,
	// not blocked-on-cap (the reported defect).
	third := ssh("third session")
	if third["status"] != "pending" || third["nonce_b64url"] == nil {
		t.Fatalf("third ssh under raised cap: %v", third)
	}
	approveSSHProposal(t, rig, auth)
	if got := len(rig.agent.liveSSHGrants()); got != 2 {
		t.Fatalf("live = %d, want 2", got)
	}
	// at the raised cap, the next blocks naming the
	// earliest-expiring live grant.
	fourth := ssh("fourth session")
	if fourth["status"] != "blocked" {
		t.Fatalf("fourth ssh at cap 2: %v", fourth)
	}
	earliest := rig.agent.liveSSHGrants()[0]
	for _, g := range rig.agent.liveSSHGrants() {
		if g.ExpiresAt.Before(earliest.ExpiresAt) {
			earliest = g
		}
	}
	by := assertBlockedBy(t, fourth, blockedOnCap, earliest.ID, "ssh")
	if by["purpose"] != earliest.Reason ||
		by["expires_at"] != earliest.ExpiresAt.UTC().Format(time.RFC3339) {
		t.Fatalf("cap blocked_by: %v, earliest live grant %+v", by, earliest)
	}
	// fresh override supersedes the live one to raise further.
	override("ov-persist-3", fourth["request_id"].(string), 3)
	approveSSHProposal(t, rig, auth)
	if got := len(rig.agent.liveSSHGrants()); got != 3 {
		t.Fatalf("live after supersede = %d, want 3", got)
	}
	if capNow := rig.agent.sshEffectiveCap(time.Now()); capNow != 3 {
		t.Fatalf("cap after supersede = %d, want 3", capNow)
	}
	// revoke-all still ends the override (and the grants).
	nonce, _ := randomBytes(16)
	issuedAt := time.Now().UTC().Truncate(time.Second)
	challenge := challengeFor(revokeCanonicalBytes(rig.agent.cfg.NodeName, issuedAt), nonce, rig.agent.cfg.NodeName)
	a := auth.assertion(t, challenge)
	if _, err := rig.agent.processSignedMessage(signedMessage{
		Kind: "revoke_all", NodeID: rig.agent.cfg.NodeName,
		IssuedAt: issuedAt.Format(time.RFC3339), Nonce: b64urlEncode(nonce),
		Assertion: &a,
	}, "relay"); err != nil {
		t.Fatal(err)
	}
	if capNow := rig.agent.sshEffectiveCap(time.Now()); capNow != 1 {
		t.Fatalf("cap after revoke-all = %d, want 1", capNow)
	}
	if st := rig.agent.proposalStatus(""); st["queue"].(map[string]any)["cap_override"] != nil {
		t.Fatalf("cap_override after revoke-all: %v", st["queue"])
	}
	if got := len(rig.agent.liveSSHGrants()); got != 0 {
		t.Fatalf("live after revoke-all = %d, want 0", got)
	}
	if !hasAuditEvent(auditEvents(t, rig), "cap_returned") {
		t.Fatal("revoke-all cap return not audited")
	}
}

// oz Dec 30, 2026 uncap: "i really think we should just remove
// the cap on ssh grants lol.. or keep one but make it
// unrealistically high" — defaults 64/64, both settings
// validated 1..256, cap override ceiling 256. the 1 signable
// slot is untouched (queue mechanics tests pin cap 1 / queue 8
// in the rig; production defaults are asserted here).
func TestUncapDefaultsAndRanges(t *testing.T) {
	var s agentSettings
	s.applyDefaults()
	if s.MaxLiveSSH != 64 || s.QueueMaxQueued != 64 {
		t.Fatalf("defaults max_live_ssh=%d queue_max_queued=%d, want 64/64", s.MaxLiveSSH, s.QueueMaxQueued)
	}
	if err := s.validate(); err != nil {
		t.Fatalf("default settings invalid: %v", err)
	}
	for _, v := range []int{1, 64, 256} {
		s.MaxLiveSSH, s.QueueMaxQueued = v, v
		if err := s.validate(); err != nil {
			t.Fatalf("settings %d/%d refused: %v", v, v, err)
		}
	}
	for _, v := range []int{-1, 257} {
		s.MaxLiveSSH, s.QueueMaxQueued = v, 64
		if err := s.validate(); err == nil {
			t.Fatalf("max_live_ssh %d accepted", v)
		}
		s.MaxLiveSSH, s.QueueMaxQueued = 64, v
		if err := s.validate(); err == nil {
			t.Fatalf("queue_max_queued %d accepted", v)
		}
	}
	if capOverrideMaxLive != 256 {
		t.Fatalf("capOverrideMaxLive = %d, want 256", capOverrideMaxLive)
	}
}

// a signed cap override past the old ceiling of 4 is accepted
// end to end (validation, signature, admission), not just
// range-checked: max_live_ssh 65 admits the blocked head and
// the effective cap becomes 65 until the signed expiry.
func TestCapOverrideAboveOldCeiling(t *testing.T) {
	rig := newTestRig(t) // rig pins cap 1 for mechanics
	enableSSH(t, rig)
	auth := newTestAuthenticator(t, -7)
	enrollKey(t, rig, auth, "phone")
	now := time.Now().UTC().Truncate(time.Second)

	resetProposalRate(rig)
	if _, err := rig.agent.proposeSSH(sshReq(rig, testSSHKey(t))); err != nil {
		t.Fatal(err)
	}
	approveSSHProposal(t, rig, auth) // live 1, cap 1

	resetProposalRate(rig)
	blocked, err := rig.agent.proposeSSH(sshReq(rig, testSSHKey(t)))
	if err != nil {
		t.Fatal(err)
	}
	if blocked["status"] != "blocked" {
		t.Fatalf("blocked view: %v", blocked)
	}
	ov := &capOverride{
		Action: "cap_override", AdmitRequestID: blocked["request_id"].(string),
		ID: "ov-uncap", IssuedAt: now, ExpiresAt: now.Add(2 * time.Hour),
		MaxLiveSSH: 65, NodeID: rig.agent.cfg.NodeName,
	}
	if _, err := rig.agent.processSignedMessage(overrideMessage(t, rig, auth, ov), "relay"); err != nil {
		t.Fatalf("override max_live_ssh 65 refused: %v", err)
	}
	if capNow := rig.agent.sshEffectiveCap(time.Now()); capNow != 65 {
		t.Fatalf("cap = %d, want 65", capNow)
	}
	approveSSHProposal(t, rig, auth) // admitted proposal signs -> live
	if got := len(rig.agent.liveSSHGrants()); got != 2 {
		t.Fatalf("live = %d, want 2", got)
	}
}
