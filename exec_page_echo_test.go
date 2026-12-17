package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// regression: dec 16 2026 exec drill refused twice on device after
// oz approved on the phone. the approve page echoes the exec object
// parsed from the canonical bytes, where windows paths are
// lowercased with forward slashes; the pending grant stores
// canonicalize() output (mixed case, backslashes). execFieldDiffs
// compared raw strings, so cwd+entries always "differed" on
// windows. posix proofs passed because posix canonical form is the
// stored form. exact drill payload pinned here.

// drillPendingExec is the exact dec 16 drill scope in pending form
// (canonicalize output on windows), ttl 600.
func drillPendingExec() *execGrant {
	issued := time.Date(2026, 12, 17, 5, 57, 58, 0, time.UTC)
	return &execGrant{
		Kind: "exec", Action: "exec",
		Cwd: `C:\Users\oz\Downloads`,
		Entries: []execEntry{{
			Program: `C:\Windows\System32\ping.exe`,
			Args: []execArg{
				litArg("-n"),
				{Slot: "count", Kind: "int", Min: intPtr(1), Max: intPtr(30)},
				litArg("127.0.0.1"),
			},
			Env: []string{},
		}},
		ExpiresAt: issued.Add(600 * time.Second), ID: "exec-20261217-065758-abcdef",
		IssuedAt: issued, IssuedBy: "oz-phone-passkey",
		MaxConcurrent: 1, MaxJobSeconds: 60, NodeID: "FLYUSA-32",
		Reason: "first exec drill: ping localhost, output read, mid-run kill proof (windows job object)",
	}
}

// drillCanonicalBytes is the byte-exact canonical form both sides
// produce for the drill (page canonicalExecBytes verified identical
// in approve tests; agent canonicalBytesFor(true) here).
const drillCanonicalBytes = `{"action":"exec","cwd":"c:/users/oz/downloads","entries":[{"args":["-n",{"kind":"int","max":30,"min":1,"slot":"count"},"127.0.0.1"],"env":[],"program":"c:/windows/system32/ping.exe"}],"expires_at":"2026-12-17T06:07:58Z","id":"exec-20261217-065758-abcdef","issued_at":"2026-12-17T05:57:58Z","issued_by":"oz-phone-passkey","max_concurrent":1,"max_job_seconds":60,"node_id":"FLYUSA-32","reason":"first exec drill: ping localhost, output read, mid-run kill proof (windows job object)"}`

func TestExecDrillCanonicalBytesExact(t *testing.T) {
	if got := string(drillPendingExec().canonicalBytesFor(true)); got != drillCanonicalBytes {
		t.Fatalf("agent canonical != pinned drill bytes:\n got %s\nwant %s", got, drillCanonicalBytes)
	}
}

func TestExecDrillPageEchoNoDiffs(t *testing.T) {
	pending := drillPendingExec()
	// page posts exec = JSON.parse(canonical_bytes).
	var signed execGrant
	if err := json.Unmarshal([]byte(drillCanonicalBytes), &signed); err != nil {
		t.Fatal(err)
	}
	if diffs := execFieldDiffsFor(&signed, pending, true); len(diffs) > 0 {
		t.Fatalf("page echo of exact drill refused by field diffs: %v", diffs)
	}
	// an actually edited scope still diffs under windows form.
	edited := signed
	edited.Cwd = "c:/users/oz/documents"
	if diffs := execFieldDiffsFor(&edited, pending, true); len(diffs) != 1 ||
		!strings.Contains(diffs[0], "cwd") {
		t.Fatalf("edited cwd diffs = %v, want [cwd ...]", diffs)
	}
	edited = signed
	edited.Entries = append([]execEntry{}, signed.Entries...)
	edited.Entries[0].Program = "c:/windows/system32/curl.exe"
	if diffs := execFieldDiffsFor(&edited, pending, true); len(diffs) != 1 ||
		!strings.Contains(diffs[0], "entries") {
		t.Fatalf("edited program diffs = %v, want [entries ...]", diffs)
	}
}

// end-to-end shape the page actually sends: signed object round-
// tripped through the canonical bytes JSON, never a clone of the
// pending grant. the clone-based tests above cannot catch form
// divergence between stored and canonical representations.
func TestExecSignedApprovalPageEchoRoundTrip(t *testing.T) {
	rig, script := execRig(t)
	pythonProgramPath = pythonProgram(t)
	auth := newTestAuthenticator(t, -7)
	enrollKey(t, rig, auth, "phone")

	view, err := rig.agent.proposeExec(probeRequest(rig, script))
	if err != nil {
		t.Fatal(err)
	}
	var signed execGrant
	if err := json.Unmarshal([]byte(view["canonical_bytes"].(string)), &signed); err != nil {
		t.Fatal(err)
	}
	result, err := rig.agent.processSignedMessage(
		execMessage(t, rig, auth, &signed), "relay")
	if err != nil {
		t.Fatalf("page-echo signed exec approval refused: %v", err)
	}
	if result["status"] != "approved" || result["kind"] != "exec" {
		t.Fatalf("approval result: %v", result)
	}
}
