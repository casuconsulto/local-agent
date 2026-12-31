package main

import (
	"bufio"
	"bytes"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// phase 2b.1 gate tests (spec section 4 amendment): denial cooldown
// ladder, relay re-post healing, enroll confirm re-prompt, push notify
// codes. qr encoder tests live in qr_test.go.

// proposal lifetime is 15 minutes (oz dec 18, was 5: missed ssh
// proposals). enrollment/revoke freshness stay 5.
func TestProposalExpiry15Minutes(t *testing.T) {
	if proposalExpiry != 15*time.Minute {
		t.Fatalf("proposalExpiry = %s, want 15m", proposalExpiry)
	}
	if enrollmentExpiry != 5*time.Minute || revokeFreshness != 5*time.Minute {
		t.Fatalf("enrollment/revoke freshness moved: %s/%s",
			enrollmentExpiry, revokeFreshness)
	}
}

func TestDenialCooldownLadder(t *testing.T) {
	for n, want := range map[int]time.Duration{
		1: 60 * time.Second, 2: 5 * time.Minute, 3: 15 * time.Minute,
		4: 15 * time.Minute, 9: 15 * time.Minute,
	} {
		if got := denialCooldownFor(n); got != want {
			t.Fatalf("denialCooldownFor(%d) = %s, want %s", n, got, want)
		}
	}

	rig := newTestRig(t)
	auth := newTestAuthenticator(t, coseAlgES256)
	enrollKey(t, rig, auth, "phone")

	cur := time.Now()
	rig.agent.approve.now = func() time.Time { return cur }

	denyOnce := func(wantSeconds int64) {
		t.Helper()
		resetProposalRate(rig)
		propose(t, rig, grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, TTLSeconds: 1800, Reason: "ladder"})
		result, err := rig.agent.processSignedMessage(denialMessage(t, rig, auth, "no"), "relay")
		if err != nil {
			t.Fatalf("signed denial refused: %v", err)
		}
		if result["cooldown_seconds"] != wantSeconds {
			t.Fatalf("cooldown_seconds = %v, want %d", result["cooldown_seconds"], wantSeconds)
		}
		// inside the cooldown, a fresh proposal refuses
		resetProposalRate(rig)
		if _, err := rig.agent.proposeGrant(grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, Reason: "too soon"}); err == nil {
			t.Fatal("proposal inside denial cooldown accepted")
		}
		cur = cur.Add(time.Duration(wantSeconds)*time.Second + time.Second)
	}

	denyOnce(60)  // first signed denial
	denyOnce(300) // second inside the hour escalates
	denyOnce(900) // third
	denyOnce(900) // fourth caps at 15m

	// a successful approval resets the ladder
	resetProposalRate(rig)
	propose(t, rig, grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, TTLSeconds: 1800, Reason: "yes this time"})
	signed := cloneGrant(rig.agent.approve.firstSignable().grant)
	if _, err := rig.agent.processSignedMessage(approvalMessage(t, rig, auth, signed), "relay"); err != nil {
		t.Fatalf("approval refused: %v", err)
	}
	denyOnce(60)
	denyOnce(300)

	// denials older than the 1h window fall off: after a quiet hour the
	// next no is a first no again, not an escalation
	cur = cur.Add(denialLadderWindow + time.Minute)
	denyOnce(60)

	// audit carries the rung
	found := false
	for _, e := range auditEvents(t, rig) {
		if e.Event == "proposal_denied" && e.Args["cooldown_seconds"] != nil && e.Args["denials_in_window"] != nil {
			found = true
		}
	}
	if !found {
		t.Fatal("proposal_denied audit missing cooldown rung")
	}
}

// silence and garbage are free: an expired proposal and a forged denial
// start no cooldown and do not advance the ladder.
func TestDenialLadderSilenceAndGarbageFree(t *testing.T) {
	rig := newTestRig(t)
	auth := newTestAuthenticator(t, coseAlgES256)
	enrollKey(t, rig, auth, "phone")
	stranger := newTestAuthenticator(t, coseAlgES256)

	cur := time.Now()
	rig.agent.approve.now = func() time.Time { return cur }

	// expiry by silence
	resetProposalRate(rig)
	view := propose(t, rig, grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, TTLSeconds: 1800, Reason: "anyone there"})
	cur = cur.Add(proposalExpiry + time.Minute)
	if st := rig.agent.proposalStatus(view["request_id"].(string)); st["status"] != "expired" {
		t.Fatalf("status after expiry: %v", st)
	}
	// forged denial (unenrolled key): burns the nonce, starts nothing
	resetProposalRate(rig)
	propose(t, rig, grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, TTLSeconds: 1800, Reason: "forged no next"})
	if _, err := rig.agent.processSignedMessage(denialMessage(t, rig, stranger, "fake"), "relay"); err == nil {
		t.Fatal("forged denial accepted")
	}
	// the next real denial is still the first rung
	resetProposalRate(rig)
	propose(t, rig, grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, TTLSeconds: 1800, Reason: "real no"})
	result, err := rig.agent.processSignedMessage(denialMessage(t, rig, auth, "no"), "relay")
	if err != nil {
		t.Fatalf("signed denial refused: %v", err)
	}
	if result["cooldown_seconds"] != int64(60) {
		t.Fatalf("cooldown after silence+garbage = %v, want 60 (ladder untouched)", result["cooldown_seconds"])
	}
}

// the agent re-posts the pending proposal and the open enrollment on
// every poll cycle, so a relay restart that drops its in-memory
// mailbox heals within one cycle instead of stranding the request.
func TestRelayRepostHealsRestart(t *testing.T) {
	fake := newFakeRelay()
	srv := httptest.NewServer(fake.handler())
	defer srv.Close()
	rig := newRelayRig(t, srv.URL)
	rig.agent.relay.interval = time.Hour // drive cycles by hand
	auth := newTestAuthenticator(t, coseAlgES256)
	enrollKey(t, rig, auth, "phone")

	view := propose(t, rig, grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, TTLSeconds: 600, Reason: "repost drill"})
	requestID := view["request_id"].(string)
	// cycle() is TryLock-guarded against the poller goroutine, so drive
	// it until it lands rather than assuming one call ran.
	driveUntil := func(what string, cond func() bool) {
		waitFor(t, what, func() bool {
			rig.agent.relay.cycle()
			return cond()
		})
	}
	driveUntil("proposal posted", func() bool {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		_, stored := fake.proposals[requestID]
		return stored
	})
	fake.mu.Lock()
	posts := fake.proposalPosts
	fake.mu.Unlock()

	// relay restart: mailbox gone. the next cycle re-posts it.
	fake.dropState()
	driveUntil("proposal re-posted after relay state drop", func() bool {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		_, restored := fake.proposals[requestID]
		return restored
	})
	fake.mu.Lock()
	postsAfter := fake.proposalPosts
	fake.mu.Unlock()
	if postsAfter <= posts {
		t.Fatalf("proposal posts did not increase: %d -> %d", posts, postsAfter)
	}

	// answer-preserving: a signed answer already at the relay survives
	// the re-post in the same cycle that collects it.
	signed := cloneGrant(rig.agent.approve.firstSignable().grant)
	fake.mu.Lock()
	fake.responses[requestID] = approvalMessage(t, rig, auth, signed)
	fake.mu.Unlock()
	fake.dropState() // proposal side dropped again; answer remains
	driveUntil("approval collected after re-post", func() bool {
		return rig.agent.proposalStatus(requestID)["status"] == "approved"
	})
	if st := rig.agent.proposalStatus(requestID); st["status"] != "approved" {
		t.Fatalf("status after re-post + collect: %v, want approved", st)
	}
}

func TestRelayRepostEnrollmentHealsRestart(t *testing.T) {
	fake := newFakeRelay()
	srv := httptest.NewServer(fake.handler())
	defer srv.Close()
	rig := newRelayRig(t, srv.URL)
	rig.agent.relay.interval = time.Hour

	info, err := rig.agent.startEnrollment("phone")
	if err != nil {
		t.Fatal(err)
	}
	driveUntil := func(what string, cond func() bool) {
		waitFor(t, what, func() bool {
			rig.agent.relay.cycle()
			return cond()
		})
	}
	driveUntil("enrollment posted", func() bool {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		_, stored := fake.enrollments[info.EnrollmentID]
		return stored
	})
	fake.dropState()
	driveUntil("enrollment re-posted after relay state drop", func() bool {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		_, restored := fake.enrollments[info.EnrollmentID]
		return restored
	})
	fake.mu.Lock()
	payload, restored := fake.enrollments[info.EnrollmentID]
	posts := fake.enrollmentPosts
	fake.mu.Unlock()
	if !restored {
		t.Fatal("enrollment not re-posted after relay state drop")
	}
	if posts < 2 {
		t.Fatalf("enrollment posts = %d, want re-posts", posts)
	}
	if payload["code_hash"] == "" || payload["code"] != nil {
		t.Fatalf("re-posted enrollment payload leaks or lacks code hash: %v", payload)
	}
	rig.agent.cancelEnrollment()
}

// enroll confirm: non-yes input re-prompts instead of cancelling the
// ceremony; explicit cancel words cancel; attempts are bounded.
func TestConfirmPrompt(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  bool
	}{
		{"yes", "yes\n", true},
		{"yes no newline", "yes", true},
		{"case and space", "  YES \n", true},
		{"typo then yes", "yse\nyes\n", true},
		{"enter then yes", "\nyes\n", true},
		{"y is not yes, then yes", "y\nyes\n", true},
		{"no cancels", "no\nyes\n", false},
		{"cancel cancels", "cancel\nyes\n", false},
		{"quit cancels", " Quit \nyes\n", false},
		{"garbage then no", "huh\nno\n", false},
		{"eof cancels", "", false},
		{"garbage eof cancels", "huh", false},
		{"four misses then yes", "a\nb\nc\nd\nyes\n", true},
		{"five misses cancel", "a\nb\nc\nd\ne\nyes\n", false},
	}
	for _, tc := range cases {
		var out bytes.Buffer
		got := confirmPrompt(bufio.NewReader(strings.NewReader(tc.input)), &out, "phone")
		if got != tc.want {
			t.Fatalf("%s: confirmPrompt(%q) = %v, want %v (out: %q)", tc.name, tc.input, got, tc.want, out.String())
		}
	}
	// cancel word stops immediately: exactly one prompt, the trailing
	// yes is never read as confirmation
	var out bytes.Buffer
	if confirmPrompt(bufio.NewReader(strings.NewReader("no\nyes\n")), &out, "phone") {
		t.Fatal("no followed by yes confirmed")
	}
	if n := strings.Count(out.String(), "type yes"); n != 1 {
		t.Fatalf("prompts after immediate cancel = %d, want 1", n)
	}
	// re-prompt tells oz the key is not activated yet
	out.Reset()
	confirmPrompt(bufio.NewReader(strings.NewReader("yse\nyes\n")), &out, "phone")
	if !strings.Contains(out.String(), "not a yes") {
		t.Fatalf("re-prompt output missing guidance: %q", out.String())
	}
}

// push notify codes: hash-only registration, 10m expiry, audit, and
// fail-closed when the relay is down or unconfigured.
func TestNotifyCodeAndRevoke(t *testing.T) {
	fake := newFakeRelay()
	srv := httptest.NewServer(fake.handler())
	defer srv.Close()
	rig := newRelayRig(t, srv.URL)

	before := time.Now()
	info, err := rig.agent.notifyCode()
	if err != nil {
		t.Fatalf("notifyCode: %v", err)
	}
	if len(normalizeEnrollCode(info.Code)) != 10 {
		t.Fatalf("notify code %q: want enrollment shape (10 chars + dash)", info.Code)
	}
	if info.ApprovalURL != "https://approve.casuconsulto.click/?notify=1" {
		t.Fatalf("notify url = %q", info.ApprovalURL)
	}
	expiry, err := time.Parse(time.RFC3339, info.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	if expiry.Before(before.Add(notifyCodeExpiry-time.Minute)) || expiry.After(time.Now().Add(notifyCodeExpiry+time.Minute)) {
		t.Fatalf("notify expiry %s, want ~10m out", info.ExpiresAt)
	}
	fake.mu.Lock()
	hash, relayExpiry, posts := fake.pushCodeHash, fake.pushCodeExpiry, fake.pushCodePosts
	auth := fake.authHeaders[len(fake.authHeaders)-1]
	fake.mu.Unlock()
	if posts != 1 || relayExpiry != info.ExpiresAt {
		t.Fatalf("relay push/code posts=%d expiry=%q, want 1/%q", posts, relayExpiry, info.ExpiresAt)
	}
	if hash != enrollCodeHash(normalizeEnrollCode(info.Code)) {
		t.Fatal("relay got something other than the code hash")
	}
	if hash == info.Code || strings.Contains(hash, normalizeEnrollCode(info.Code)) {
		t.Fatal("relay payload leaks the code")
	}
	if auth != "Bearer relay_testkey" {
		t.Fatalf("push/code auth header %q", auth)
	}
	if !hasAuditEvent(auditEvents(t, rig), "push_notify_code_issued") {
		t.Fatal("notify code issuance not audited")
	}
	for _, e := range auditEvents(t, rig) {
		if strings.Contains(e.Reason, info.Code) {
			t.Fatal("notify code leaked into audit")
		}
	}

	if err := rig.agent.notifyRevoke(); err != nil {
		t.Fatalf("notifyRevoke: %v", err)
	}
	fake.mu.Lock()
	revokes := fake.pushRevokes
	fake.mu.Unlock()
	if revokes != 1 {
		t.Fatalf("push revokes = %d, want 1", revokes)
	}
	if !hasAuditEvent(auditEvents(t, rig), "push_notify_revoked") {
		t.Fatal("notify revoke not audited")
	}

	// admin dispatch reaches both ops (the cli path)
	srvAdmin := &adminServer{agent: rig.agent}
	if resp := srvAdmin.dispatch(adminRequest{Op: "approve_notify_code"}); !resp.OK || resp.Notify == nil || resp.Notify.Code == "" {
		t.Fatalf("admin notify_code: %+v", resp)
	}
	if resp := srvAdmin.dispatch(adminRequest{Op: "approve_notify_revoke"}); !resp.OK {
		t.Fatalf("admin notify_revoke: %+v", resp)
	}
}

func TestNotifyFailsClosed(t *testing.T) {
	// relay refusing (500): no code shown, error says not valid
	fake := newFakeRelay()
	fake.pushStatus = 500
	srv := httptest.NewServer(fake.handler())
	defer srv.Close()
	rig := newRelayRig(t, srv.URL)
	info, err := rig.agent.notifyCode()
	if err == nil || info != nil {
		t.Fatalf("notifyCode with relay 500: info=%v err=%v, want nil/error", info, err)
	}
	if !strings.Contains(err.Error(), "not valid") {
		t.Fatalf("error does not say code is not valid: %v", err)
	}
	if err := rig.agent.notifyRevoke(); err == nil || !strings.Contains(err.Error(), "NOT revoked") {
		t.Fatalf("notifyRevoke with relay 500: %v", err)
	}
	if !hasAuditEvent(auditEvents(t, rig), "push_notify_code_failed") ||
		!hasAuditEvent(auditEvents(t, rig), "push_notify_revoke_failed") {
		t.Fatal("notify failures not audited")
	}

	// relay unreachable
	down := newRelayRig(t, "http://127.0.0.1:1")
	if info, err := down.agent.notifyCode(); err == nil || info != nil {
		t.Fatalf("notifyCode relay down: info=%v err=%v", info, err)
	}
	if err := down.agent.notifyRevoke(); err == nil {
		t.Fatal("notifyRevoke relay down accepted")
	}

	// relay unconfigured (no relay key): no code, explicit error
	bare := newTestRig(t)
	if bare.agent.relay != nil {
		t.Fatal("test rig unexpectedly has a relay")
	}
	if info, err := bare.agent.notifyCode(); err == nil || info != nil {
		t.Fatalf("notifyCode unconfigured: info=%v err=%v", info, err)
	}
	if err := bare.agent.notifyRevoke(); err == nil {
		t.Fatal("notifyRevoke unconfigured accepted")
	}
}
