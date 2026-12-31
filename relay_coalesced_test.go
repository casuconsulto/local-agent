package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// coalesced duplicate notices (approval-card-identity, dec 26
// 2026): the relay's unsigned word that a proposal folded into
// a primary. handling is narrowing only — drop the duplicate
// slot, issue nothing, start no cooldown, complete any linked
// intent as coalesced, promote the next queued — whatever
// resolution the primary reached.

func coalescedRaw(t *testing.T, notice map[string]any) json.RawMessage {
	t.Helper()
	data, err := json.Marshal(notice)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// a coalesced notice in the signable proposal's mailbox drops
// it and promotes the queued next proposal in the same cycle.
// signed-looking junk riding along is ignored, never verified
// or issued from.
func TestCoalescedNoticeDropsPendingPromotesNext(t *testing.T) {
	fake := newIntentFakeRelay()
	rig, _, _ := newIntentRig(t, fake)

	dup := propose(t, rig, grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, TTLSeconds: 600, Reason: "duplicate ask"})
	dupID := dup["request_id"].(string)
	resetProposalRate(rig)
	next := propose(t, rig, grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, TTLSeconds: 600, Reason: "next in queue"})
	nextID := next["request_id"].(string)
	if next["status"] != "queued" {
		t.Fatalf("second proposal status %v, want queued", next["status"])
	}

	fake.mu.Lock()
	fake.rawResponses[dupID] = coalescedRaw(t, map[string]any{
		"kind": "coalesced", "request_id": dupID,
		"primary_request_id": "req-primary-1", "resolution": "approved",
		"dedupe_key": "abc123def456", "ask_count": 3,
		"detail": "same question as req-primary-1",
		// junk that must not turn the notice into an approval
		"assertion": map[string]any{"credential_id": "x"},
		"proposal":  map[string]any{"verbs": []string{"D"}},
	})
	fake.mu.Unlock()

	driveIntentCycles(t, rig, "duplicate dropped, next promoted", func() bool {
		p := rig.agent.approve.firstSignable()
		return p != nil && p.requestID == nextID
	})
	st := rig.agent.proposalStatus(dupID)
	if st["status"] != "coalesced" {
		t.Fatalf("duplicate status %v, want coalesced", st)
	}
	if detail, _ := st["detail"].(string); !strings.Contains(detail, "req-primary-1") ||
		!strings.Contains(detail, "approved") {
		t.Fatalf("coalesced detail does not name primary/resolution: %q", detail)
	}
	if names := rig.toolNames(t); names["file_delete"] {
		t.Fatal("coalesced notice issued a grant")
	}
	entries := auditEvents(t, rig)
	if !hasAuditEvent(entries, "proposal_coalesced") {
		t.Fatal("coalesced drop not audited")
	}
	if hasAuditEvent(entries, "approval_refused") {
		t.Fatal("coalesced notice was treated as a signed message")
	}
	for _, e := range entries {
		if e.Event == "proposal_coalesced" && e.Args["dropped"] != true {
			t.Fatalf("proposal_coalesced audit dropped=%v, want true", e.Args["dropped"])
		}
	}
	fake.mu.Lock()
	_, stillThere := fake.rawResponses[dupID]
	fake.mu.Unlock()
	if stillThere {
		t.Fatal("coalesced notice not DELETE-acked")
	}
}

// a duplicate queued behind its primary: its mailbox is polled
// while queued, the slot drops, and its linked intent
// completes as coalesced (not approved/denied) while the
// primary stays signable.
func TestCoalescedNoticeQueuedIntentCompletesCoalesced(t *testing.T) {
	fake := newIntentFakeRelay()
	rig, script, _ := newIntentRig(t, fake)
	cur := time.Now().Truncate(time.Second)
	rig.agent.approve.now = func() time.Time { return cur }
	fake.addIntent(intentPayload("intent-primary", probeRequest(rig, script), cur, cur.Add(10*time.Minute)))
	fake.addIntent(intentPayload("intent-dup", probeRequest(rig, script), cur.Add(time.Second), cur.Add(10*time.Minute)))

	driveIntentCycles(t, rig, "primary intent claimed", func() bool {
		return len(fake.claimAttempts("intent-primary")) >= 1
	})
	cur = cur.Add(proposalMinGap + time.Second) // past the proposal rate gap
	driveIntentCycles(t, rig, "duplicate intent claimed queued", func() bool {
		return len(fake.claimAttempts("intent-dup")) >= 1
	})
	primaryID, _ := fake.claimAttempts("intent-primary")[0]["request_id"].(string)
	dupClaim := fake.claimAttempts("intent-dup")[0]
	dupID, _ := dupClaim["request_id"].(string)
	if dupClaim["status"] != "queued" {
		t.Fatalf("duplicate claim status %v, want queued", dupClaim["status"])
	}

	fake.mu.Lock()
	fake.rawResponses[dupID] = coalescedRaw(t, map[string]any{
		"kind": "coalesced", "request_id": dupID,
		"primary_request_id": primaryID, "resolution": "pending",
		"dedupe_key": "abc123def456", "ask_count": 2,
		"detail": "folded into the pending primary",
	})
	fake.mu.Unlock()

	driveIntentCycles(t, rig, "duplicate intent completed coalesced", func() bool {
		return len(fake.completionAttempts("intent-dup")) >= 1
	})
	done := fake.completionAttempts("intent-dup")[0]
	if done["status"] != "coalesced" {
		t.Fatalf("duplicate intent completion %v, want coalesced", done)
	}
	if detail, _ := done["detail"].(string); !strings.Contains(detail, primaryID) {
		t.Fatalf("coalesced completion detail does not name primary: %q", detail)
	}
	if rig.agent.relay.trackedIntent("intent-dup") != nil {
		t.Fatal("duplicate tracker retained after coalesced completion")
	}
	// primary untouched: still signable, no grant issued, queue empty
	if p := rig.agent.approve.firstSignable(); p == nil || p.requestID != primaryID {
		t.Fatalf("primary pending after duplicate drop: %+v", p)
	}
	if len(rig.agent.approve.queue) != 0 {
		t.Fatalf("queue after duplicate drop: %d entries", len(rig.agent.approve.queue))
	}
	if grants, _ := rig.agent.exec.list(); len(grants) != 0 {
		t.Fatal("coalesced notice issued an exec grant")
	}
	if st := rig.agent.proposalStatus(dupID); st["status"] != "coalesced" ||
		st["intent_id"] != "intent-dup" {
		t.Fatalf("duplicate proposal status: %v", st)
	}
}

// whatever the primary's resolution, the duplicate drops the
// same way: no grant on approved, no denial cooldown on
// denied, no re-ask on expired, next queued promotes.
func TestCoalescedNoticeResolutionsNeverIssueOrCoolDown(t *testing.T) {
	for _, resolution := range []string{"approved", "denied", "expired", "pending"} {
		t.Run(resolution, func(t *testing.T) {
			rig := newTestRig(t)
			dup := propose(t, rig, grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, TTLSeconds: 600, Reason: "duplicate ask"})
			dupID := dup["request_id"].(string)
			resetProposalRate(rig)
			next := propose(t, rig, grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, TTLSeconds: 600, Reason: "next in queue"})
			nextID := next["request_id"].(string)

			dropped := rig.agent.processCoalescedNotice(coalescedNotice{
				Kind: "coalesced", RequestID: dupID,
				PrimaryRequestID: "req-primary-1", Resolution: resolution,
				DedupeKey: "abc123def456", AskCount: 2,
			}, dupID)
			if !dropped {
				t.Fatalf("resolution %s: duplicate not dropped", resolution)
			}
			if st := rig.agent.proposalStatus(dupID); st["status"] != "coalesced" {
				t.Fatalf("resolution %s: duplicate status %v", resolution, st)
			}
			if p := rig.agent.approve.firstSignable(); p == nil || p.requestID != nextID {
				t.Fatalf("resolution %s: next not promoted: %+v", resolution, p)
			}
			if names := rig.toolNames(t); names["file_delete"] {
				t.Fatalf("resolution %s: notice issued a grant", resolution)
			}
			if !rig.agent.approve.cooldownUntil.IsZero() {
				t.Fatalf("resolution %s: unsigned notice started a denial cooldown", resolution)
			}
			// and the gate agrees: a fresh proposal queues
			// instead of refusing on cooldown.
			resetProposalRate(rig)
			third := propose(t, rig, grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, TTLSeconds: 600, Reason: "after coalesce"})
			if third["status"] != "queued" {
				t.Fatalf("resolution %s: proposal after coalesce: %v", resolution, third)
			}
		})
	}
}

// malformed notices drop nothing; a notice for an unknown or
// already-resolved proposal drops nothing and never overwrites
// the recorded outcome.
func TestCoalescedNoticeMalformedDropsNothing(t *testing.T) {
	rig := newTestRig(t)
	dup := propose(t, rig, grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, TTLSeconds: 600, Reason: "duplicate ask"})
	dupID := dup["request_id"].(string)

	malformed := []coalescedNotice{
		{Kind: "approval", RequestID: dupID, PrimaryRequestID: "req-primary-1"},
		{Kind: "coalesced", RequestID: "req-someone-else", PrimaryRequestID: "req-primary-1"},
		{Kind: "coalesced", RequestID: dupID, PrimaryRequestID: ""},
		{Kind: "coalesced", RequestID: dupID, PrimaryRequestID: dupID},
		{Kind: "coalesced", RequestID: dupID, PrimaryRequestID: "req-primary-1", AskCount: -1},
	}
	for _, notice := range malformed {
		if rig.agent.processCoalescedNotice(notice, dupID) {
			t.Fatalf("malformed notice dropped the proposal: %+v", notice)
		}
		if p := rig.agent.approve.firstSignable(); p == nil || p.requestID != dupID {
			t.Fatalf("malformed notice disturbed pending: %+v (%+v)", p, notice)
		}
	}
	if n := countAuditEvent(auditEvents(t, rig), "proposal_coalesced_refused"); n != len(malformed) {
		t.Fatalf("proposal_coalesced_refused audits = %d, want %d", n, len(malformed))
	}

	// unknown request: audited, nothing dropped, pending stands
	if rig.agent.processCoalescedNotice(coalescedNotice{
		Kind: "coalesced", RequestID: "req-unknown",
		PrimaryRequestID: "req-primary-1", Resolution: "approved",
	}, "req-unknown") {
		t.Fatal("notice for unknown proposal reported a drop")
	}
	if p := rig.agent.approve.firstSignable(); p == nil || p.requestID != dupID {
		t.Fatalf("unknown notice disturbed pending: %+v", p)
	}

	// a good notice drops it; a second, late notice naming a
	// different primary does not rewrite the outcome.
	if !rig.agent.processCoalescedNotice(coalescedNotice{
		Kind: "coalesced", RequestID: dupID,
		PrimaryRequestID: "req-primary-1", Resolution: "denied", AskCount: 2,
	}, dupID) {
		t.Fatal("valid notice did not drop")
	}
	if rig.agent.processCoalescedNotice(coalescedNotice{
		Kind: "coalesced", RequestID: dupID,
		PrimaryRequestID: "req-primary-2", Resolution: "approved", AskCount: 3,
	}, dupID) {
		t.Fatal("late notice reported a second drop")
	}
	st := rig.agent.proposalStatus(dupID)
	if st["status"] != "coalesced" ||
		!strings.Contains(st["detail"].(string), "req-primary-1") {
		t.Fatalf("late notice rewrote outcome: %v", st)
	}
}

func TestIntentCompletionForCoalescedOutcome(t *testing.T) {
	status, detail := intentCompletionForOutcome(&proposalOutcome{
		requestID: "req-dup", status: "coalesced", kind: "exec",
		detail: "duplicate proposal coalesced into primary req-primary-1 (primary resolution: approved, ask_count 2)",
	}, false)
	if status != "coalesced" || !strings.Contains(detail, "req-primary-1") {
		t.Fatalf("coalesced completion = %q %q", status, detail)
	}
}
