package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// regression shape from the v0.4.1 exec lesson, applied to ssh
// before it can bite: the approve page echoes the ssh object
// parsed from the canonical bytes, where the windows cwd is
// lowercased with forward slashes; the pending grant stores
// canonicalize() output (mixed case, backslashes). sshFieldDiffs
// compares cwd in canonical form, so the page echo of the exact
// pinned fixture produces zero diffs. posix proofs cannot catch
// this because posix canonical form is the stored form.

// pinnedPendingSSH is the approve fixture in pending form
// (canonicalize output on windows).
func pinnedPendingSSH() *sshGrant {
	issued := time.Date(2026, 12, 18, 19, 0, 0, 0, time.UTC)
	return &sshGrant{
		Kind: "ssh", Action: "ssh",
		Cwd:       `C:\Users\oz\Documents\Proj`,
		ExpiresAt: issued.Add(3600 * time.Second),
		ID:        "ssh-20261218-190000-a1b2c3",
		IssuedAt:  issued, IssuedBy: "oz-phone-passkey",
		NodeID:     "flyusa-32",
		PublicKey:  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFEzOVLQU6MAydp2gEC5crfD+DCgNrYhyTxPrfAv9awJ",
		Reason:     "sequential debug <multi-step> & fix — next command depends on last output",
		TTLSeconds: 3600, User: "oz",
	}
}

const pinnedSSHCanonicalBytes = `{"action":"ssh","cwd":"c:/users/oz/documents/proj","expires_at":"2026-12-18T20:00:00Z","id":"ssh-20261218-190000-a1b2c3","issued_at":"2026-12-18T19:00:00Z","issued_by":"oz-phone-passkey","node_id":"flyusa-32","public_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFEzOVLQU6MAydp2gEC5crfD+DCgNrYhyTxPrfAv9awJ","reason":"sequential debug <multi-step> & fix — next command depends on last output","ttl_seconds":3600,"user":"oz"}`

func TestSSHPinnedCanonicalBytesExact(t *testing.T) {
	g := pinnedPendingSSH()
	if got := string(g.canonicalBytesFor(true)); got != pinnedSSHCanonicalBytes {
		t.Fatalf("agent canonical != pinned bytes:\n got %s\nwant %s", got, pinnedSSHCanonicalBytes)
	}
	if got := g.canonicalHash(); got == "" {
		t.Fatal("empty canonical hash")
	}
	if got := g.fingerprint(); got != "SHA256:2iFSwFPx7JCuS3xkCmyWi6/75fGrZ+YWPF9f8f1dH44" {
		t.Fatalf("fingerprint %s", got)
	}
}

func TestSSHPageEchoNoDiffs(t *testing.T) {
	pending := pinnedPendingSSH()
	// page posts ssh = JSON.parse(canonical_bytes).
	var signed sshGrant
	if err := json.Unmarshal([]byte(pinnedSSHCanonicalBytes), &signed); err != nil {
		t.Fatal(err)
	}
	if diffs := sshFieldDiffsFor(&signed, pending, true); len(diffs) > 0 {
		t.Fatalf("page echo of pinned fixture refused by field diffs: %v", diffs)
	}
	// actually edited scopes still diff under windows form.
	edited := signed
	edited.Cwd = "c:/users/oz/downloads"
	if diffs := sshFieldDiffsFor(&edited, pending, true); len(diffs) != 1 ||
		!strings.Contains(diffs[0], "cwd") {
		t.Fatalf("edited cwd diffs = %v, want [cwd ...]", diffs)
	}
	edited = signed
	edited.User = "administrator"
	if diffs := sshFieldDiffsFor(&edited, pending, true); len(diffs) != 1 ||
		!strings.Contains(diffs[0], "user") {
		t.Fatalf("edited user diffs = %v, want [user ...]", diffs)
	}
	edited = signed
	edited.TTLSeconds = 14400
	if diffs := sshFieldDiffsFor(&edited, pending, true); len(diffs) != 1 ||
		!strings.Contains(diffs[0], "ttl_seconds") {
		t.Fatalf("edited ttl diffs = %v, want [ttl_seconds ...]", diffs)
	}
}

// end-to-end shape the page actually sends on posix: signed
// object round-tripped through canonical bytes JSON.
func TestSSHSignedApprovalPageEchoRoundTrip(t *testing.T) {
	rig := newTestRig(t)
	enableSSH(t, rig)
	auth := newTestAuthenticator(t, -7)
	enrollKey(t, rig, auth, "phone")
	view, err := rig.agent.proposeSSH(sshReq(rig, testSSHKey(t)))
	if err != nil {
		t.Fatal(err)
	}
	var signed sshGrant
	if err := json.Unmarshal([]byte(view["canonical_bytes"].(string)), &signed); err != nil {
		t.Fatal(err)
	}
	result, err := rig.agent.processSignedMessage(sshMessage(t, rig, auth, &signed), "relay")
	if err != nil {
		t.Fatalf("page-echo signed ssh approval refused: %v", err)
	}
	if result["status"] != "approved" || result["kind"] != "ssh" {
		t.Fatalf("approval result: %v", result)
	}
}
