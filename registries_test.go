package main

// registry separation pins (dec 18 2026): the approve login
// passkey (casu-mcp passkeys.json) and the local-agent approver
// (approvers.json here) share an rp. proposal payloads must
// name the active approver credential ids so the page can
// constrain signing ceremonies with allowCredentials, and the
// unenrolled refusal must name the registry + enroll path
// instead of leaving oz to guess which passkey he saved where.

import (
	"strings"
	"testing"
)

func TestApproverCredentialIDsActiveOnly(t *testing.T) {
	s := &approveState{approvers: []*approver{
		{Name: "phone", CredentialID: "aaa", Status: "active"},
		{Name: "old", CredentialID: "bbb", Status: "revoked"},
		{Name: "bitwarden", CredentialID: "ccc", Status: "active"},
	}}
	ids := s.approverCredentialIDsLocked()
	if len(ids) != 2 || ids[0] != "aaa" || ids[1] != "ccc" {
		t.Fatalf("ids = %v, want [aaa ccc] (active only)", ids)
	}
	// empty store: empty slice, never nil — the page reads []
	// as "no approvers enrolled" vs absent field = old agent.
	empty := (&approveState{}).approverCredentialIDsLocked()
	if empty == nil || len(empty) != 0 {
		t.Fatalf("empty ids = %v, want non-nil []", empty)
	}
}

func TestUnenrolledRefusalNamesRegistryAndEnrollPath(t *testing.T) {
	s := &approveState{approvers: []*approver{
		{Name: "phone", CredentialID: "aaa", Status: "active"},
		{Name: "old", CredentialID: "bbb", Status: "revoked"},
	}}
	_, err := s.lookupApproverLocked("login-passkey-cred")
	if err == nil {
		t.Fatal("unenrolled credential accepted")
	}
	for _, want := range []string{
		"unenrolled", "approvers.json", "approve login passkey",
		"cannot sign", "local-agent approve enroll",
		"approve.casuconsulto.click", "fingerprint", "re-propose",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal %q missing %q", err, want)
		}
	}
	_, err = s.lookupApproverLocked("bbb")
	if err == nil || !strings.Contains(err.Error(), "revoked") ||
		!strings.Contains(err.Error(), "local-agent approve enroll") {
		t.Fatalf("revoked refusal = %v, want name + enroll path", err)
	}
	ap, err := s.lookupApproverLocked("aaa")
	if err != nil || ap.Name != "phone" {
		t.Fatalf("active approver lookup = %v, %v", ap, err)
	}
}

// every proposal kind's relay payload carries the approver ids;
// enrollment payload too (page excludeCredentials). driven
// through the real proposal views via the test rig.
func TestProposalViewsCarryApproverCredentialIDs(t *testing.T) {
	rig := newTestRig(t)
	auth := newTestAuthenticator(t, coseAlgES256)
	enrollKey(t, rig, auth, "phone")
	want := b64urlEncode(auth.credID)

	check := func(kind string, view map[string]any) {
		t.Helper()
		ids, ok := view["approver_credential_ids"].([]string)
		if !ok || len(ids) != 1 || ids[0] != want {
			t.Fatalf("%s view approver_credential_ids = %v, want [%s]",
				kind, view["approver_credential_ids"], want)
		}
	}

	// every kind's view, directly off pending proposals
	views := map[string]*pendingProposal{
		"grant":  {kind: "grant", grant: &grant{}},
		"update": {kind: "update", update: &updateProposal{}},
		"exec":   {kind: "exec", exec: &execGrant{}},
		"ssh":    {kind: "ssh", ssh: &sshGrant{}},
	}
	for kind, pending := range views {
		pending.requestID = "req-test-" + kind
		pending.nonce = make([]byte, 16)
		rig.agent.approve.mu.Lock()
		view := rig.agent.proposalViewLocked(pending)
		rig.agent.approve.mu.Unlock()
		check(kind, view)
	}

	// enrollment payload
	if _, err := rig.agent.startEnrollment("bitwarden"); err != nil {
		t.Fatal(err)
	}
	check("enrollment", rig.agent.enrollmentRelayPayload())
	rig.agent.cancelEnrollment()
}
