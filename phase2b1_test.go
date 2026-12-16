package main

import (
	"testing"
	"time"
)

// phase 2b.1 gate tests (spec section 4 amendment): denial cooldown
// ladder, relay re-post healing, enroll confirm re-prompt, push notify
// codes. qr encoder tests live in qr_test.go.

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
	signed := cloneGrant(rig.agent.approve.pending.grant)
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
