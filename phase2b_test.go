package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// phase 2b gate tests (spec section 11, phone approval subset). the
// authenticator is generated keys signing real webauthn shapes
// (webauthn_test.go); the relay is a local fake implementing the
// documented contract. nothing here touches a real phone or network.

func cloneGrant(g *grant) *grant {
	c := *g
	c.Verbs = append([]string{}, g.Verbs...)
	c.Paths = append([]string{}, g.Paths...)
	c.Tools = append([]string{}, g.Tools...)
	c.URLs = append([]string{}, g.URLs...)
	c.RecursivePaths = append([]string{}, g.RecursivePaths...)
	return &c
}

// enrollKey runs the full local ceremony directly against the agent:
// start (admin-equivalent), attestation + test signature, confirm.
func enrollKey(t *testing.T, rig *testRig, auth *testAuthenticator, name string) {
	t.Helper()
	info, err := rig.agent.startEnrollment(name)
	if err != nil {
		t.Fatalf("startEnrollment: %v", err)
	}
	e := rig.agent.approve.enrollment
	node := rig.agent.cfg.NodeName
	att := auth.attestation(t, challengeFor(enrollCanonicalBytes("enroll", e.id, node), e.nonce, node), "none")
	testAssertion := auth.assertion(t, challengeFor(enrollCanonicalBytes("enroll_test", e.id, node), e.nonce, node))
	if _, err := rig.agent.processSignedMessage(signedMessage{
		Kind: "enrollment", EnrollmentID: e.id, Code: info.Code,
		Attestation: &att, TestAssertion: &testAssertion,
	}, "admin"); err != nil {
		t.Fatalf("enrollment submission: %v", err)
	}
	if _, err := rig.agent.confirmEnrollment(); err != nil {
		t.Fatalf("confirmEnrollment: %v", err)
	}
}

func propose(t *testing.T, rig *testRig, req grantRequest) map[string]any {
	t.Helper()
	if req.Reason == "" {
		req.Reason = "test proposal"
	}
	view, err := rig.agent.proposeGrant(req)
	if err != nil {
		t.Fatalf("propose %+v: %v", req, err)
	}
	return view
}

// resetProposalRate clears rate-limit bookkeeping so a test can run many
// proposals back to back; rate limiting itself has its own test.
func resetProposalRate(rig *testRig) {
	rig.agent.approve.mu.Lock()
	rig.agent.approve.proposeTimes = nil
	rig.agent.approve.mu.Unlock()
}

// approvalMessage signs for the signable proposal carrying
// signed's grant id (multisignable: not necessarily the
// first), falling back to the first signable for tampered-id
// cases.
func approvalMessage(t *testing.T, rig *testRig, auth *testAuthenticator, signed *grant) signedMessage {
	t.Helper()
	var p *pendingProposal
	for _, q := range rig.agent.approve.signables {
		if q.kind == "grant" && q.grant.ID == signed.ID {
			p = q
		}
	}
	if p == nil {
		p = rig.agent.approve.firstSignable()
	}
	if p == nil {
		t.Fatal("approvalMessage with no signable proposal")
	}
	challenge := challengeFor(signed.canonicalBytes(), p.nonce, rig.agent.cfg.NodeName)
	a := auth.assertion(t, challenge)
	return signedMessage{Kind: "approval", RequestID: p.requestID, Proposal: signed, Assertion: &a}
}

func denialMessage(t *testing.T, rig *testRig, auth *testAuthenticator, text string) signedMessage {
	t.Helper()
	p := rig.agent.approve.firstSignable()
	if p == nil {
		t.Fatal("denialMessage with no signable proposal")
	}
	return denialMessageFor(t, rig, auth, p.requestID, text)
}

func denialMessageFor(t *testing.T, rig *testRig, auth *testAuthenticator, requestID, text string) signedMessage {
	t.Helper()
	p := rig.agent.approve.signableByID(requestID)
	if p == nil {
		t.Fatalf("denialMessageFor with no signable proposal %q", requestID)
	}
	challenge := challengeFor(denialCanonicalBytes(p.requestID, rig.agent.cfg.NodeName, text), p.nonce, rig.agent.cfg.NodeName)
	a := auth.assertion(t, challenge)
	return signedMessage{Kind: "denial", RequestID: p.requestID, DenialText: text, Assertion: &a}
}

func auditEvents(t *testing.T, rig *testRig) []auditEntry {
	t.Helper()
	entries, err := readAuditEntries(rig.audit)
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

func hasAuditEvent(entries []auditEntry, event string) bool {
	for _, e := range entries {
		if e.Event == event {
			return true
		}
	}
	return false
}

func TestProposalLifecycle(t *testing.T) {
	rig := newTestRig(t)
	sub := filepath.Join(rig.root, "sub")
	os.MkdirAll(sub, 0o755)

	// proposal through the MCP tool surface
	result := rig.callTool(t, "grant_propose", map[string]any{
		"verbs": []any{"D"}, "paths": []any{sub}, "ttl_seconds": float64(600),
		"reason": "clean scratch",
	})
	if result["isError"] == true {
		t.Fatalf("grant_propose refused: %v", result)
	}
	structured := result["structuredContent"].(map[string]any)
	requestID := structured["request_id"].(string)
	if structured["canonical_hash"] == "" || structured["status"] != "pending" {
		t.Fatalf("proposal view: %v", structured)
	}
	// the page re-canonicalizes from this declaration; it must match
	// the form canonicalBytes actually used on this os (slice 3 proof:
	// page assuming windows made linux proposals unrenderable).
	if structured["path_normalization"] != pathNormalization() {
		t.Fatalf("path_normalization = %v, want %s", structured["path_normalization"], pathNormalization())
	}
	// proposal alone exposes no write tools
	if names := rig.toolNames(t); len(names) != 15 || names["file_delete"] {
		t.Fatalf("proposal exposed tools: %v", names)
	}
	// second proposal while pending refuses
	if _, err := rig.agent.proposeGrant(grantRequest{Verbs: []string{"D"}, Paths: []string{sub}, Reason: "again"}); err == nil {
		t.Fatal("second proposal while pending accepted")
	}
	// status: pending, then unknown id
	if st := rig.agent.proposalStatus(requestID); st["status"] != "pending" {
		t.Fatalf("status = %v", st)
	}
	if st := rig.agent.proposalStatus("req-nope"); st["status"] != "unknown" {
		t.Fatalf("unknown status = %v", st)
	}
	// expiry: 5 minutes unanswered is a denial by silence
	base := time.Now()
	rig.agent.approve.now = func() time.Time { return base.Add(proposalExpiry + time.Minute) }
	if st := rig.agent.proposalStatus(requestID); st["status"] != "expired" {
		t.Fatalf("status after expiry = %v", st)
	}
	if !hasAuditEvent(auditEvents(t, rig), "proposal_expired") {
		t.Fatal("proposal expiry not audited")
	}
	rig.agent.approve.now = time.Now
	resetProposalRate(rig)
	// over-cap proposals refuse at propose time, before oz is bothered
	for name, req := range map[string]grantRequest{
		"ttl over max":   {Verbs: []string{"D"}, Paths: []string{sub}, TTLSeconds: 99999},
		"outside roots":  {Verbs: []string{"D"}, Paths: []string{rig.outside}},
		"exec tool":      {Verbs: []string{"C", "U", "D"}, Paths: []string{sub}, Tools: []string{"exec"}},
		"unknown verb":   {Verbs: []string{"X"}, Paths: []string{sub}},
		"missing reason": {Verbs: []string{"D"}, Paths: []string{sub}, Reason: " "},
	} {
		req.Reason = "caps test"
		if name == "missing reason" {
			req.Reason = " "
		}
		if _, err := rig.agent.proposeGrant(req); err == nil {
			t.Fatalf("%s proposal accepted", name)
		}
		resetProposalRate(rig)
	}
}

func TestProposalRateLimit(t *testing.T) {
	rig := newTestRig(t)
	now := time.Now()
	rig.agent.approve.mu.Lock()
	for i := 0; i < proposalRateMax; i++ {
		rig.agent.approve.proposeTimes = append(rig.agent.approve.proposeTimes, now.Add(-time.Duration(i+1)*time.Minute))
	}
	rig.agent.approve.mu.Unlock()
	if _, err := rig.agent.proposeGrant(grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, Reason: "spam"}); err == nil {
		t.Fatal("proposal over hourly rate accepted")
	}
	resetProposalRate(rig)
	rig.agent.approve.mu.Lock()
	rig.agent.approve.proposeTimes = []time.Time{now.Add(-5 * time.Second)}
	rig.agent.approve.mu.Unlock()
	if _, err := rig.agent.proposeGrant(grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, Reason: "spam"}); err == nil {
		t.Fatal("proposal inside minimum gap accepted")
	}
}

func TestPhoneApprovalHappyPath(t *testing.T) {
	rig := newTestRig(t)
	auth := newTestAuthenticator(t, coseAlgES256)
	enrollKey(t, rig, auth, "phone")
	scratch := filepath.Join(rig.root, "scratch")
	os.MkdirAll(scratch, 0o755)
	victim := filepath.Join(scratch, "junk.txt")
	writeFile(t, victim, "junk")

	view := propose(t, rig, grantRequest{Verbs: []string{"D"}, Paths: []string{scratch}, TTLSeconds: 600, Reason: "clean scratch"})
	signed := cloneGrant(rig.agent.approve.firstSignable().grant)
	msg := approvalMessage(t, rig, auth, signed)
	// wire round-trip: the message as the relay would carry it
	wire, _ := json.Marshal(msg)
	var decoded signedMessage
	if err := json.Unmarshal(wire, &decoded); err != nil {
		t.Fatal(err)
	}
	result, err := rig.agent.processSignedMessage(decoded, "relay")
	if err != nil {
		t.Fatalf("valid approval refused: %v", err)
	}
	if result["status"] != "approved" || result["key_name"] != "phone" {
		t.Fatalf("approval result: %v", result)
	}
	if st := rig.agent.proposalStatus(view["request_id"].(string)); st["status"] != "approved" || st["grant_id"] == "" {
		t.Fatalf("status after approval: %v", st)
	}
	// exactly the signed scope: D tools in scratch, delete works there
	names := rig.toolNames(t)
	if !names["file_delete"] || !names["dir_delete"] || names["file_write"] {
		t.Fatalf("tools after phone grant: %v", names)
	}
	del := rig.callTool(t, "file_delete", mutation(victim))
	if del["isError"] == true {
		t.Fatalf("delete under phone grant refused: %v", del)
	}
	// replayed assertion refuses: nonce burned, no pending request
	if _, err := rig.agent.processSignedMessage(decoded, "relay"); err == nil {
		t.Fatal("replayed approval accepted")
	}
	// audit names the key and carries the assertion hash
	found := false
	for _, e := range auditEvents(t, rig) {
		if e.Event == "grant_issued" && e.Caller == "oz-phone-passkey" &&
			e.Args["key_name"] == "phone" && e.Args["assertion_hash"] != nil &&
			e.Args["request_id"] == view["request_id"] {
			found = true
		}
	}
	if !found {
		t.Fatal("grant_issued audit entry for phone approval missing key/assertion/request")
	}
}

func TestApprovalTamperRefusals(t *testing.T) {
	rig := newTestRig(t)
	auth := newTestAuthenticator(t, coseAlgEdDSA)
	enrollKey(t, rig, auth, "phone")
	sub := filepath.Join(rig.root, "sub")
	os.MkdirAll(sub, 0o755)

	// each case: propose UD on sub, then present a signed scope that
	// widens or edits it. signing the tampered scope must refuse on
	// subset/caps; editing after signing must refuse on signature.
	cases := map[string]func(signed *grant){
		"verb added":      func(g *grant) { g.Verbs = []string{"C", "U", "D"} },
		"path widened":    func(g *grant) { g.Paths = []string{rig.root} },
		"ttl extended":    func(g *grant) { g.ExpiresAt = g.ExpiresAt.Add(time.Hour) },
		"reason swapped":  func(g *grant) { g.Reason = "something else entirely" },
		"hard delete on":  func(g *grant) { g.HardDelete = true },
		"backups off":     func(g *grant) { g.Backups = false },
		"issued_by local": func(g *grant) { g.IssuedBy = "oz-local-cli" },
	}
	for name, mutate := range cases {
		resetProposalRate(rig)
		propose(t, rig, grantRequest{Verbs: []string{"U", "D"}, Paths: []string{sub}, TTLSeconds: 600, Reason: "tamper test"})
		signed := cloneGrant(rig.agent.approve.firstSignable().grant)
		mutate(signed)
		msg := approvalMessage(t, rig, auth, signed)
		if _, err := rig.agent.processSignedMessage(msg, "relay"); err == nil {
			t.Fatalf("%s: tampered signed scope approved", name)
		}
		if names := rig.toolNames(t); len(names) != 15 {
			t.Fatalf("%s: refusal left tools exposed: %v", name, names)
		}
		if st := rig.agent.proposalStatus(""); st["status"] != "refused" {
			t.Fatalf("%s: status = %v, want refused (nonce burned)", name, st)
		}
	}
	// edit after signing: sign the exact scope, then swap the reason in
	// the envelope. canonical bytes change, challenge mismatches.
	resetProposalRate(rig)
	propose(t, rig, grantRequest{Verbs: []string{"D"}, Paths: []string{sub}, TTLSeconds: 600, Reason: "edit after sign"})
	signed := cloneGrant(rig.agent.approve.firstSignable().grant)
	msg := approvalMessage(t, rig, auth, signed)
	msg.Proposal.Reason = "edited after signing"
	if _, err := rig.agent.processSignedMessage(msg, "relay"); err == nil {
		t.Fatal("scope edited after signing approved")
	}
	// node tamper: signature over a challenge derived for another node
	resetProposalRate(rig)
	propose(t, rig, grantRequest{Verbs: []string{"D"}, Paths: []string{sub}, TTLSeconds: 600, Reason: "node test"})
	signed = cloneGrant(rig.agent.approve.firstSignable().grant)
	p := rig.agent.approve.firstSignable()
	challenge := challengeFor(signed.canonicalBytes(), p.nonce, "some-other-node")
	a := auth.assertion(t, challenge)
	msg = signedMessage{Kind: "approval", RequestID: p.requestID, Proposal: signed, Assertion: &a}
	if _, err := rig.agent.processSignedMessage(msg, "relay"); err == nil {
		t.Fatal("assertion for another node approved")
	}
	// garbage burns the nonce: junk assertion, then the real approval
	// for the same request is worthless
	resetProposalRate(rig)
	propose(t, rig, grantRequest{Verbs: []string{"D"}, Paths: []string{sub}, TTLSeconds: 600, Reason: "garbage test"})
	signed = cloneGrant(rig.agent.approve.firstSignable().grant)
	real := approvalMessage(t, rig, auth, signed)
	garbage := real
	junk := assertion{CredentialID: b64urlEncode(auth.credID), AuthenticatorData: "AAAA", ClientDataJSON: "AAAA", Signature: "AAAA"}
	garbage.Assertion = &junk
	if _, err := rig.agent.processSignedMessage(garbage, "relay"); err == nil {
		t.Fatal("garbage assertion approved")
	}
	if _, err := rig.agent.processSignedMessage(real, "relay"); err == nil {
		t.Fatal("real approval after garbage burn accepted (nonce not burned)")
	}
	if !hasAuditEvent(auditEvents(t, rig), "approval_refused") {
		t.Fatal("tamper refusals not audited")
	}
}

func TestDenialAndCooldown(t *testing.T) {
	rig := newTestRig(t)
	auth := newTestAuthenticator(t, coseAlgES256)
	enrollKey(t, rig, auth, "phone")

	propose(t, rig, grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, Reason: "please"})
	msg := denialMessage(t, rig, auth, "not while i am at iop")
	result, err := rig.agent.processSignedMessage(msg, "relay")
	if err != nil {
		t.Fatalf("signed denial refused: %v", err)
	}
	if result["status"] != "denied" || result["denial_text"] != "not while i am at iop" {
		t.Fatalf("denial result: %v", result)
	}
	st := rig.agent.proposalStatus("")
	if st["status"] != "denied" || st["denial_text"] != "not while i am at iop" {
		t.Fatalf("status after denial: %v", st)
	}
	// cooldown: immediate re-proposal refuses even with rate reset
	resetProposalRate(rig)
	if _, err := rig.agent.proposeGrant(grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, Reason: "again"}); err == nil {
		t.Fatal("proposal inside denial cooldown accepted")
	}
	// after cooldown, proposals work again (first signed denial: 60s rung)
	if result["cooldown_seconds"] != int64(60) {
		t.Fatalf("first denial cooldown_seconds = %v, want 60", result["cooldown_seconds"])
	}
	base := time.Now()
	rig.agent.approve.now = func() time.Time { return base.Add(denialCooldownFor(1) + time.Minute) }
	resetProposalRate(rig)
	propose(t, rig, grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, Reason: "later"})
	// clock stays advanced past the cooldown for the rest of the test
	// forged denial (unenrolled key) is garbage: burns nonce, starts
	// no cooldown
	stranger := newTestAuthenticator(t, coseAlgES256)
	forged := denialMessage(t, rig, stranger, "fake no")
	if _, err := rig.agent.processSignedMessage(forged, "relay"); err == nil {
		t.Fatal("denial from unenrolled key accepted")
	}
	resetProposalRate(rig)
	propose(t, rig, grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, Reason: "after forged denial"})
	if !hasAuditEvent(auditEvents(t, rig), "proposal_denied") {
		t.Fatal("denial not audited")
	}
}

func TestUnenrolledRevokedWrongOriginMissingUV(t *testing.T) {
	rig := newTestRig(t)
	auth := newTestAuthenticator(t, coseAlgES256)
	enrollKey(t, rig, auth, "phone")
	stranger := newTestAuthenticator(t, coseAlgES256)

	attempt := func(name string, build func(signed *grant, p *pendingProposal) signedMessage) {
		t.Helper()
		resetProposalRate(rig)
		propose(t, rig, grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, TTLSeconds: 600, Reason: name})
		signed := cloneGrant(rig.agent.approve.firstSignable().grant)
		msg := build(signed, rig.agent.approve.firstSignable())
		if _, err := rig.agent.processSignedMessage(msg, "relay"); err == nil {
			t.Fatalf("%s approved", name)
		}
	}
	attempt("unenrolled key", func(signed *grant, p *pendingProposal) signedMessage {
		return approvalMessage(t, rig, stranger, signed)
	})
	attempt("wrong origin", func(signed *grant, p *pendingProposal) signedMessage {
		challenge := challengeFor(signed.canonicalBytes(), p.nonce, rig.agent.cfg.NodeName)
		a := auth.assertionCustom(t, challenge, "https://hub.casuconsulto.click", flagUP|flagUV, approvalRPID)
		return signedMessage{Kind: "approval", RequestID: p.requestID, Proposal: signed, Assertion: &a}
	})
	attempt("missing UV", func(signed *grant, p *pendingProposal) signedMessage {
		challenge := challengeFor(signed.canonicalBytes(), p.nonce, rig.agent.cfg.NodeName)
		a := auth.assertionCustom(t, challenge, approvalOrigin, flagUP, approvalRPID)
		return signedMessage{Kind: "approval", RequestID: p.requestID, Proposal: signed, Assertion: &a}
	})
	// expired proposal refuses even with a valid signature
	resetProposalRate(rig)
	propose(t, rig, grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, TTLSeconds: 1800, Reason: "expiry"})
	signed := cloneGrant(rig.agent.approve.firstSignable().grant)
	msg := approvalMessage(t, rig, auth, signed)
	base := time.Now()
	rig.agent.approve.now = func() time.Time { return base.Add(proposalExpiry + time.Minute) }
	if _, err := rig.agent.processSignedMessage(msg, "relay"); err == nil {
		t.Fatal("approval of expired proposal accepted")
	}
	rig.agent.approve.now = time.Now
	// revoked key refuses
	if err := rig.agent.revokeApprover("phone"); err != nil {
		t.Fatal(err)
	}
	attempt("revoked key", func(signed *grant, p *pendingProposal) signedMessage {
		return approvalMessage(t, rig, auth, signed)
	})
	if names := rig.toolNames(t); len(names) != 15 {
		t.Fatalf("refusals left tools exposed: %v", names)
	}
}

func TestNarrowing(t *testing.T) {
	rig := newTestRig(t)
	auth := newTestAuthenticator(t, coseAlgES256)
	enrollKey(t, rig, auth, "phone")
	sub := filepath.Join(rig.root, "sub")
	os.MkdirAll(sub, 0o755)

	// propose UD on root for 30m; oz narrows to D + file_delete on sub, 10m
	propose(t, rig, grantRequest{Verbs: []string{"U", "D"}, Paths: []string{rig.root}, TTLSeconds: 1800, Reason: "narrow me"})
	signed := cloneGrant(rig.agent.approve.firstSignable().grant)
	signed.Verbs = []string{"D"}
	signed.Paths = []string{sub}
	signed.Tools = []string{"file_delete"}
	signed.ExpiresAt = signed.IssuedAt.Add(10 * time.Minute)
	msg := approvalMessage(t, rig, auth, signed)
	result, err := rig.agent.processSignedMessage(msg, "relay")
	if err != nil {
		t.Fatalf("narrowed approval refused: %v", err)
	}
	active, _ := rig.agent.grants.list()
	if len(active) != 1 {
		t.Fatalf("grants after narrowed approval: %v", active)
	}
	g := active[0]
	if strings.Join(g.Verbs, "") != "D" || len(g.Paths) != 1 || g.Paths[0] != sub ||
		len(g.Tools) != 1 || g.Tools[0] != "file_delete" ||
		g.ExpiresAt.Sub(g.IssuedAt) != 10*time.Minute {
		t.Fatalf("issued grant is not exactly the narrowed scope: %+v (result %v)", g, result)
	}
	rig.agent.grants.revokeAll()

	// non-subset: pending path is sub, signed path is the parent root
	resetProposalRate(rig)
	propose(t, rig, grantRequest{Verbs: []string{"D"}, Paths: []string{sub}, TTLSeconds: 600, Reason: "subset test"})
	signed = cloneGrant(rig.agent.approve.firstSignable().grant)
	signed.Paths = []string{rig.root}
	msg = approvalMessage(t, rig, auth, signed)
	if _, err := rig.agent.processSignedMessage(msg, "relay"); err == nil {
		t.Fatal("non-subset path approved")
	}
	// dropping tool narrowing is widening
	resetProposalRate(rig)
	propose(t, rig, grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, Tools: []string{"file_delete"}, TTLSeconds: 600, Reason: "tool narrowing"})
	signed = cloneGrant(rig.agent.approve.firstSignable().grant)
	signed.Tools = []string{}
	msg = approvalMessage(t, rig, auth, signed)
	if _, err := rig.agent.processSignedMessage(msg, "relay"); err == nil {
		t.Fatal("dropping tool narrowing approved")
	}
	// caps bind the signature: signed path inside pending scope but
	// denylisted (.ssh) refuses at re-validation
	sshDir := filepath.Join(rig.root, ".ssh")
	os.MkdirAll(sshDir, 0o755)
	resetProposalRate(rig)
	propose(t, rig, grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, TTLSeconds: 600, Reason: "caps bind"})
	signed = cloneGrant(rig.agent.approve.firstSignable().grant)
	signed.Paths = []string{sshDir}
	msg = approvalMessage(t, rig, auth, signed)
	if _, err := rig.agent.processSignedMessage(msg, "relay"); err == nil {
		t.Fatal("signed denylisted path approved; caps did not bind")
	}
}

func revokeMessage(t *testing.T, rig *testRig, auth *testAuthenticator, node string, issuedAt time.Time) signedMessage {
	t.Helper()
	nonce, err := randomBytes(16)
	if err != nil {
		t.Fatal(err)
	}
	challenge := challengeFor(revokeCanonicalBytes(node, issuedAt), nonce, node)
	a := auth.assertion(t, challenge)
	return signedMessage{
		Kind: "revoke_all", NodeID: node,
		IssuedAt: issuedAt.UTC().Format(time.RFC3339), Nonce: b64urlEncode(nonce),
		Assertion: &a,
	}
}

func TestSignedRevokeAll(t *testing.T) {
	rig := newTestRig(t)
	auth := newTestAuthenticator(t, coseAlgES256)
	enrollKey(t, rig, auth, "phone")
	rig.issue(t, grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}})
	propose(t, rig, grantRequest{Verbs: []string{"U"}, Paths: []string{rig.root}, Reason: "pending too"})
	if names := rig.toolNames(t); !names["file_delete"] {
		t.Fatal("live grant missing before revoke")
	}
	msg := revokeMessage(t, rig, auth, rig.agent.cfg.NodeName, time.Now())
	result, err := rig.agent.processSignedMessage(msg, "relay")
	if err != nil {
		t.Fatalf("signed revoke-all refused: %v", err)
	}
	if result["cancelled_request"] == "" {
		t.Fatalf("revoke-all did not cancel pending: %v", result)
	}
	if names := rig.toolNames(t); len(names) != 15 {
		t.Fatalf("tools after signed revoke-all: %v", names)
	}
	if st := rig.agent.proposalStatus(""); st["status"] != "revoked" {
		t.Fatalf("pending status after revoke-all: %v", st)
	}
	// replay refuses (burned nonce)
	if _, err := rig.agent.processSignedMessage(msg, "relay"); err == nil {
		t.Fatal("replayed revoke-all accepted")
	}
	// stale and wrong-node revokes refuse
	stale := revokeMessage(t, rig, auth, rig.agent.cfg.NodeName, time.Now().Add(-time.Hour))
	if _, err := rig.agent.processSignedMessage(stale, "relay"); err == nil {
		t.Fatal("stale revoke-all accepted")
	}
	wrongNode := revokeMessage(t, rig, auth, "other-node", time.Now())
	if _, err := rig.agent.processSignedMessage(wrongNode, "relay"); err == nil {
		t.Fatal("wrong-node revoke-all accepted")
	}
	// signed enroll/widen/extend/issue refuse by kind
	for _, kind := range []string{"enroll", "widen", "extend", "issue"} {
		if _, err := rig.agent.processSignedMessage(signedMessage{Kind: kind}, "relay"); err == nil {
			t.Fatalf("signed %s accepted", kind)
		}
	}
}

func TestEnrollmentCeremony(t *testing.T) {
	rig := newTestRig(t)
	auth := newTestAuthenticator(t, coseAlgES256)
	node := rig.agent.cfg.NodeName

	info, err := rig.agent.startEnrollment("phone")
	if err != nil {
		t.Fatal(err)
	}
	e := rig.agent.approve.enrollment
	att := auth.attestation(t, challengeFor(enrollCanonicalBytes("enroll", e.id, node), e.nonce, node), "packed")
	testAssertion := auth.assertion(t, challengeFor(enrollCanonicalBytes("enroll_test", e.id, node), e.nonce, node))
	// wrong code refuses, session survives one mistake
	if _, err := rig.agent.processSignedMessage(signedMessage{
		Kind: "enrollment", EnrollmentID: e.id, Code: "wrong-code",
		Attestation: &att, TestAssertion: &testAssertion,
	}, "relay"); err == nil {
		t.Fatal("enrollment with wrong code accepted")
	}
	// missing test assertion refuses: key cannot activate on attestation alone
	if _, err := rig.agent.processSignedMessage(signedMessage{
		Kind: "enrollment", EnrollmentID: e.id, Code: info.Code, Attestation: &att,
	}, "relay"); err == nil {
		t.Fatal("enrollment without test signature accepted")
	}
	// correct submission reaches test_verified, but the key cannot
	// approve until local confirmation
	if _, err := rig.agent.processSignedMessage(signedMessage{
		Kind: "enrollment", EnrollmentID: e.id, Code: info.Code,
		Attestation: &att, TestAssertion: &testAssertion,
	}, "relay"); err != nil {
		t.Fatalf("enrollment submission refused: %v", err)
	}
	if st := rig.agent.enrollmentStatus(); st.State != "test_verified" || st.Fingerprint == "" {
		t.Fatalf("enrollment status: %+v", st)
	}
	propose(t, rig, grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, Reason: "too soon"})
	signed := cloneGrant(rig.agent.approve.firstSignable().grant)
	if _, err := rig.agent.processSignedMessage(approvalMessage(t, rig, auth, signed), "relay"); err == nil {
		t.Fatal("unconfirmed key approved a grant")
	}
	if _, err := rig.agent.confirmEnrollment(); err != nil {
		t.Fatal(err)
	}
	// now it approves
	resetProposalRate(rig)
	propose(t, rig, grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, Reason: "now ok"})
	signed = cloneGrant(rig.agent.approve.firstSignable().grant)
	if _, err := rig.agent.processSignedMessage(approvalMessage(t, rig, auth, signed), "relay"); err != nil {
		t.Fatalf("confirmed key approval refused: %v", err)
	}
	// duplicate active name cannot start a new ceremony
	if _, err := rig.agent.startEnrollment("phone"); err == nil {
		t.Fatal("re-enroll of active name accepted")
	}
	// approvers.json persisted 0600 and reloads into a fresh agent
	path := approversPath(rig.agent.cfg)
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("approvers.json mode: %v %v", fi, err)
	}
	restarted := newAgent(rig.agent.cfg, rig.agent.policy, rig.agent.audit)
	if restarted.approve.activeApprovers() != 1 {
		t.Fatal("approver did not survive restart (store not reloaded)")
	}
	// enrollment without a local session refuses (never remote)
	stranger := newTestAuthenticator(t, coseAlgES256)
	if _, err := rig.agent.processSignedMessage(signedMessage{
		Kind: "enrollment", EnrollmentID: "enroll-nope", Code: "x",
		Attestation: &att, TestAssertion: &testAssertion,
	}, "relay"); err == nil {
		t.Fatal("enrollment without local session accepted")
	}
	_ = stranger
}

// fakeRelay implements the documented relay contract in memory.
type fakeRelay struct {
	mu           sync.Mutex
	proposals    map[string]map[string]any
	responses    map[string]signedMessage
	enrollments  map[string]map[string]any
	enrollResp   map[string]signedMessage
	revocations  []map[string]any
	authHeaders  []string
	deletes      int
	gets         int
	proposalSeen chan string
	enrollSeen   chan string
	// phase 2b.1: re-post counting + state-drop simulation + push routes
	proposalPosts   int
	enrollmentPosts int
	pushCodeHash    string
	pushCodeExpiry  string
	pushCodePosts   int
	pushRevokes     int
	pushStatus      int // forced http status for push routes; 0 = behave
}

// dropState simulates a relay restart: the in-memory mailbox (proposals
// and enrollments) vanishes. collected responses are dropped too in the
// real thing; tests that check answer-preservation drop only the
// proposal side, which is the part the agent can heal by re-posting.
func (f *fakeRelay) dropState() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.proposals = map[string]map[string]any{}
	f.enrollments = map[string]map[string]any{}
}

func newFakeRelay() *fakeRelay {
	return &fakeRelay{
		proposals: map[string]map[string]any{}, responses: map[string]signedMessage{},
		enrollments: map[string]map[string]any{}, enrollResp: map[string]signedMessage{},
		proposalSeen: make(chan string, 8), enrollSeen: make(chan string, 8),
	}
}

func (f *fakeRelay) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.authHeaders = append(f.authHeaders, r.Header.Get("Authorization"))
		path := strings.TrimPrefix(r.URL.Path, relayPathPrefix)
		parts := strings.Split(strings.Trim(path, "/"), "/")
		switch {
		case r.Method == http.MethodPost && path == "/proposals":
			var body map[string]any
			json.NewDecoder(r.Body).Decode(&body)
			id := body["request_id"].(string)
			// idempotent + answer-preserving: re-posting a request_id
			// never touches a response already collected for it.
			f.proposals[id] = body
			f.proposalPosts++
			select {
			case f.proposalSeen <- id:
			default: // re-posts every cycle must not block the handler
			}
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodGet && len(parts) == 3 && parts[0] == "proposals" && parts[2] == "response":
			f.gets++
			if msg, ok := f.responses[parts[1]]; ok {
				json.NewEncoder(w).Encode(msg)
			} else {
				w.WriteHeader(http.StatusNotFound)
			}
		case r.Method == http.MethodDelete && len(parts) == 3 && parts[0] == "proposals":
			f.deletes++
			delete(f.responses, parts[1])
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && path == "/enrollments":
			var body map[string]any
			json.NewDecoder(r.Body).Decode(&body)
			id := body["enrollment_id"].(string)
			f.enrollments[id] = body
			f.enrollmentPosts++
			select {
			case f.enrollSeen <- id:
			default:
			}
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodGet && len(parts) == 3 && parts[0] == "enrollments" && parts[2] == "response":
			f.gets++
			if msg, ok := f.enrollResp[parts[1]]; ok {
				json.NewEncoder(w).Encode(msg)
			} else {
				w.WriteHeader(http.StatusNotFound)
			}
		case r.Method == http.MethodDelete && len(parts) == 3 && parts[0] == "enrollments":
			f.deletes++
			delete(f.enrollResp, parts[1])
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && path == "/push/code":
			if f.pushStatus != 0 {
				w.WriteHeader(f.pushStatus)
				return
			}
			var body map[string]any
			json.NewDecoder(r.Body).Decode(&body)
			f.pushCodeHash, _ = body["code_hash"].(string)
			f.pushCodeExpiry, _ = body["expires_at"].(string)
			f.pushCodePosts++
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodDelete && path == "/push/subscriptions":
			if f.pushStatus != 0 {
				w.WriteHeader(f.pushStatus)
				return
			}
			f.pushRevokes++
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && path == "/revocations":
			f.gets++
			json.NewEncoder(w).Encode(map[string]any{"revocations": f.revocations})
		case r.Method == http.MethodDelete && len(parts) == 2 && parts[0] == "revocations":
			f.deletes++
			kept := f.revocations[:0]
			for _, rev := range f.revocations {
				if rev["id"] != parts[1] {
					kept = append(kept, rev)
				}
			}
			f.revocations = kept
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
}

func newRelayRig(t *testing.T, relayURL string) *testRig {
	t.Helper()
	rig := newTestRig(t)
	rig.agent.cfg.RelayBaseURL = relayURL
	rig.agent.cfg.RelayKey = "relay_testkey"
	rig.agent.relay = newRelayClient(rig.agent)
	rig.agent.relay.interval = 10 * time.Millisecond
	return rig
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestRelayEndToEnd(t *testing.T) {
	fake := newFakeRelay()
	srv := httptest.NewServer(fake.handler())
	defer srv.Close()
	rig := newRelayRig(t, srv.URL)
	auth := newTestAuthenticator(t, coseAlgES256)

	// enrollment through the relay: agent posts ceremony, page (test)
	// submits attestation + test assertion, agent picks it up polling
	info, err := rig.agent.startEnrollment("phone")
	if err != nil {
		t.Fatal(err)
	}
	var enrollmentID string
	select {
	case enrollmentID = <-fake.enrollSeen:
	case <-time.After(5 * time.Second):
		t.Fatal("enrollment never posted to relay")
	}
	fake.mu.Lock()
	payload := fake.enrollments[enrollmentID]
	fake.mu.Unlock()
	if payload["code_hash"] == "" || payload["code"] != nil {
		t.Fatalf("enrollment relay payload leaks or lacks code hash: %v", payload)
	}
	e := rig.agent.approve.enrollment
	node := rig.agent.cfg.NodeName
	att := auth.attestation(t, challengeFor(enrollCanonicalBytes("enroll", e.id, node), e.nonce, node), "none")
	testAssertion := auth.assertion(t, challengeFor(enrollCanonicalBytes("enroll_test", e.id, node), e.nonce, node))
	fake.mu.Lock()
	fake.enrollResp[enrollmentID] = signedMessage{
		Kind: "enrollment", EnrollmentID: enrollmentID, Code: info.Code,
		Attestation: &att, TestAssertion: &testAssertion,
	}
	fake.mu.Unlock()
	waitFor(t, "enrollment test_verified via relay", func() bool {
		return rig.agent.enrollmentStatus().State == "test_verified"
	})
	if _, err := rig.agent.confirmEnrollment(); err != nil {
		t.Fatal(err)
	}

	// proposal through the relay
	view := propose(t, rig, grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, TTLSeconds: 600, Reason: "relay drill"})
	var requestID string
	select {
	case requestID = <-fake.proposalSeen:
	case <-time.After(5 * time.Second):
		t.Fatal("proposal never posted to relay")
	}
	if requestID != view["request_id"] {
		t.Fatalf("relay proposal id %s != %v", requestID, view["request_id"])
	}
	signed := cloneGrant(rig.agent.approve.firstSignable().grant)
	fake.mu.Lock()
	fake.responses[requestID] = approvalMessage(t, rig, auth, signed)
	fake.mu.Unlock()
	waitFor(t, "approval via relay", func() bool {
		return rig.agent.proposalStatus(requestID)["status"] == "approved"
	})
	if names := rig.toolNames(t); !names["file_delete"] {
		t.Fatal("relay-approved grant does not expose file_delete")
	}
	// every agent request carried the relay key
	fake.mu.Lock()
	for _, h := range fake.authHeaders {
		if h != "Bearer relay_testkey" {
			t.Fatalf("relay request without relay key: %q", h)
		}
	}
	getsAfterApproval := fake.gets
	fake.mu.Unlock()
	// no ambient polling: with nothing pending, GETs stop
	time.Sleep(150 * time.Millisecond)
	fake.mu.Lock()
	if fake.gets != getsAfterApproval {
		t.Fatalf("ambient polling after approval: gets %d -> %d", getsAfterApproval, fake.gets)
	}
	fake.mu.Unlock()
	// signed revoke-all picked up on a caller-driven grant_status cycle
	rev := revokeMessage(t, rig, auth, node, time.Now())
	fake.mu.Lock()
	fake.revocations = append(fake.revocations, map[string]any{"id": "rev-1", "message": rev})
	fake.mu.Unlock()
	rig.agent.relay.mu.Lock()
	rig.agent.relay.lastCycle = time.Time{}
	rig.agent.relay.mu.Unlock()
	result := rig.callTool(t, "grant_status", map[string]any{})
	if result["isError"] == true {
		t.Fatalf("grant_status refused: %v", result)
	}
	if names := rig.toolNames(t); len(names) != 15 {
		t.Fatalf("signed revoke via relay did not kill grant: %v", names)
	}
}

func TestRelayUnreachableFailsClosed(t *testing.T) {
	rig := newRelayRig(t, "http://127.0.0.1:1") // nothing listening
	auth := newTestAuthenticator(t, coseAlgES256)
	enrollKey(t, rig, auth, "phone")
	// proposal still works locally; status pending; failure audited
	view := propose(t, rig, grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, Reason: "relay down"})
	rig.agent.relay.cycle()
	if st := rig.agent.proposalStatus(view["request_id"].(string)); st["status"] != "pending" {
		t.Fatalf("status with relay down: %v", st)
	}
	if names := rig.toolNames(t); len(names) != 15 {
		t.Fatalf("relay failure exposed tools: %v", names)
	}
	waitFor(t, "relay_error audit", func() bool {
		return hasAuditEvent(auditEvents(t, rig), "relay_error")
	})
	// local submission path still approves (paste fallback)
	signed := cloneGrant(rig.agent.approve.firstSignable().grant)
	if _, err := rig.agent.processSignedMessage(approvalMessage(t, rig, auth, signed), "admin"); err != nil {
		t.Fatalf("local approval with relay down refused: %v", err)
	}
}

// TestCanonicalFixtures pins the byte forms slice 2's approval page must
// reproduce: testdata/canonical-fixtures.json was generated by an
// independent implementation of the documented rules, and the agent
// must recompute every vector exactly. if agent and page ever disagree
// about these bytes, approvals fail closed — this test is what keeps
// that from being discovered by oz's phone.
func TestCanonicalFixtures(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "canonical-fixtures.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fx struct {
		RPID     string `json:"rp_id"`
		Origin   string `json:"origin"`
		Proposal []struct {
			Name            string `json:"name"`
			Proposal        grant  `json:"proposal"`
			CanonicalBytes  string `json:"canonical_bytes"`
			CanonicalSHA256 string `json:"canonical_sha256"`
			NonceB64URL     string `json:"nonce_b64url"`
			NodeID          string `json:"node_id"`
			ChallengeB64URL string `json:"challenge_b64url"`
		} `json:"proposal_vectors"`
		Denial []struct {
			Name            string `json:"name"`
			RequestID       string `json:"request_id"`
			NodeID          string `json:"node_id"`
			DenialText      string `json:"denial_text"`
			CanonicalBytes  string `json:"canonical_bytes"`
			NonceB64URL     string `json:"nonce_b64url"`
			ChallengeB64URL string `json:"challenge_b64url"`
		} `json:"denial_vectors"`
		Revoke []struct {
			Name            string `json:"name"`
			NodeID          string `json:"node_id"`
			IssuedAt        string `json:"issued_at"`
			CanonicalBytes  string `json:"canonical_bytes"`
			NonceB64URL     string `json:"nonce_b64url"`
			ChallengeB64URL string `json:"challenge_b64url"`
		} `json:"revoke_vectors"`
		Enrollment []struct {
			Name            string `json:"name"`
			Action          string `json:"action"`
			EnrollmentID    string `json:"enrollment_id"`
			NodeID          string `json:"node_id"`
			CanonicalBytes  string `json:"canonical_bytes"`
			NonceB64URL     string `json:"nonce_b64url"`
			ChallengeB64URL string `json:"challenge_b64url"`
		} `json:"enrollment_vectors"`
		WindowsPaths []struct {
			Input      string `json:"input"`
			Normalized string `json:"normalized"`
		} `json:"windows_path_vectors"`
	}
	if err := json.Unmarshal(data, &fx); err != nil {
		t.Fatal(err)
	}
	if fx.RPID != approvalRPID || fx.Origin != approvalOrigin {
		t.Fatalf("fixture rp/origin %q %q != agent %q %q", fx.RPID, fx.Origin, approvalRPID, approvalOrigin)
	}
	checkChallenge := func(name, canonical, nonceB64, node, wantChallenge string) {
		t.Helper()
		nonce, err := b64urlDecode(nonceB64)
		if err != nil {
			t.Fatalf("%s nonce: %v", name, err)
		}
		if got := b64urlEncode(challengeFor([]byte(canonical), nonce, node)); got != wantChallenge {
			t.Fatalf("%s challenge = %s, want %s", name, got, wantChallenge)
		}
	}
	for _, v := range fx.Proposal {
		g := v.Proposal
		if got := string(g.canonicalBytesFor(true)); got != v.CanonicalBytes {
			t.Fatalf("%s canonical bytes:\n got %s\nwant %s", v.Name, got, v.CanonicalBytes)
		}
		sum := sha256Hex([]byte(v.CanonicalBytes))
		if sum != v.CanonicalSHA256 {
			t.Fatalf("%s canonical sha256 = %s, want %s", v.Name, sum, v.CanonicalSHA256)
		}
		checkChallenge(v.Name, v.CanonicalBytes, v.NonceB64URL, v.NodeID, v.ChallengeB64URL)
	}
	for _, v := range fx.Denial {
		if got := string(denialCanonicalBytes(v.RequestID, v.NodeID, v.DenialText)); got != v.CanonicalBytes {
			t.Fatalf("%s canonical bytes:\n got %s\nwant %s", v.Name, got, v.CanonicalBytes)
		}
		checkChallenge(v.Name, v.CanonicalBytes, v.NonceB64URL, v.NodeID, v.ChallengeB64URL)
	}
	for _, v := range fx.Revoke {
		issuedAt, err := time.Parse(time.RFC3339, v.IssuedAt)
		if err != nil {
			t.Fatal(err)
		}
		if got := string(revokeCanonicalBytes(v.NodeID, issuedAt)); got != v.CanonicalBytes {
			t.Fatalf("%s canonical bytes:\n got %s\nwant %s", v.Name, got, v.CanonicalBytes)
		}
		checkChallenge(v.Name, v.CanonicalBytes, v.NonceB64URL, v.NodeID, v.ChallengeB64URL)
	}
	for _, v := range fx.Enrollment {
		if got := string(enrollCanonicalBytes(v.Action, v.EnrollmentID, v.NodeID)); got != v.CanonicalBytes {
			t.Fatalf("%s canonical bytes:\n got %s\nwant %s", v.Name, got, v.CanonicalBytes)
		}
		checkChallenge(v.Name, v.CanonicalBytes, v.NonceB64URL, v.NodeID, v.ChallengeB64URL)
	}
	for _, v := range fx.WindowsPaths {
		if got := normalizeCanonicalPath(v.Input, true); got != v.Normalized {
			t.Fatalf("windows path %q = %q, want %q", v.Input, got, v.Normalized)
		}
	}
}
