package main

import (
	"errors"
	"fmt"
	"net/http"
	"time"
)

// push notification subscribe codes (phase 2b.1, spec section 4).
//
// the approval page can subscribe to web push so a proposal buzzes
// oz's phone; the relay holds the subscription and sends the push
// (doorbell only — the passkey ceremony is unchanged, and the push
// carries no authority). the question this file answers is how the
// page proves it may subscribe for this node.
//
// choice: a one-time code minted in the local elevated cli, same
// alphabet/hash shape as the enrollment code. the alternative — a
// passkey-signed subscribe request — cannot work: the relay would have
// to verify the signature, but the relay holds no approver keys (the
// agent pins them, deliberately; handing the relay the pinned-key
// store would make the untrusted mailbox a verifier and widen what a
// relay compromise can do). the agent could verify a signed subscribe
// if the subscription travelled agent-ward, but then the subscription
// (a push endpoint + keys, i.e. a capability to buzz oz) would reach
// the agent and tacitus's side of the wire, which is exactly what the
// design avoids: the subscription never reaches the agent. so the
// agent mints a short-lived code, posts only its hash to the relay,
// oz types the code into the page, and the page subscribes directly
// with the relay. the code is a subscribe capability for 10 minutes,
// nothing more: it cannot approve, deny, enroll, or read proposals.
//
// fail closed: if the relay is unconfigured or unreachable, no code is
// shown and the error says the code is not valid. a code oz cannot use
// must never look like one he can.

const notifyCodeExpiry = 10 * time.Minute

// notifyInfo is what the local cli sees over the admin channel. the
// code appears here and nowhere else agent-side; the relay gets only
// its hash.
type notifyInfo struct {
	Code        string `json:"code,omitempty"`
	ExpiresAt   string `json:"expires_at,omitempty"`
	ApprovalURL string `json:"approval_url"`
}

func notifyURL() string { return approvalOrigin + "/?notify=1" }

// notifyCode mints a one-time push-subscribe code and registers its
// hash with the relay. admin channel only (elevated local cli), like
// enrollment: subscribing a phone to proposal buzzes is a local act.
func (a *agent) notifyCode() (*notifyInfo, error) {
	if a.relay == nil {
		a.audit.append(auditEntry{
			Event: "push_notify_code_failed", Caller: "oz-local-cli", Result: "error",
			Reason: "relay not configured (no relay_key); no subscribe code issued",
		})
		return nil, errors.New("relay is not configured (no relay_key in config); no code issued, nothing to enter on the page")
	}
	code, err := newEnrollCode() // same alphabet/shape as enrollment codes
	if err != nil {
		return nil, err
	}
	expiresAt := a.approve.now().Add(notifyCodeExpiry).UTC()
	body := map[string]any{
		"code_hash":  enrollCodeHash(normalizeEnrollCode(code)),
		"expires_at": expiresAt.Format(time.RFC3339),
	}
	status, _, err := a.relay.do(http.MethodPost, relayPathPrefix+"/push/code", body)
	if err != nil || status/100 != 2 {
		reason := fmt.Sprintf("relay http %d", status)
		if err != nil {
			reason = err.Error()
		}
		a.audit.append(auditEntry{
			Event: "push_notify_code_failed", Caller: "oz-local-cli", Result: "error",
			Reason: "relay refused/unreachable registering subscribe code hash: " + reason,
		})
		return nil, fmt.Errorf("relay unreachable or refusing (%s); the code was not registered and is not valid — nothing to enter on the page", reason)
	}
	if err := a.audit.append(auditEntry{
		Event: "push_notify_code_issued", Caller: "oz-local-cli", Result: "ok",
		Reason: "one-time push subscribe code registered with relay (hash only)",
		Args:   map[string]any{"expires_at": expiresAt.Format(time.RFC3339)},
	}); err != nil {
		// the hash is registered but oz never sees the code, so it is
		// unusable and expires in 10 minutes; still fail closed.
		return nil, errors.New("audit log unwritable; subscribe code withheld (fail closed)")
	}
	return &notifyInfo{
		Code: code, ExpiresAt: expiresAt.Format(time.RFC3339),
		ApprovalURL: notifyURL(),
	}, nil
}

// notifyRevoke asks the relay to drop every push subscription for this
// node. local and immediate, like approver revocation; the agent never
// held the subscriptions, so this is a relay-side delete it requests
// with the relay key.
func (a *agent) notifyRevoke() error {
	if a.relay == nil {
		a.audit.append(auditEntry{
			Event: "push_notify_revoke_failed", Caller: "oz-local-cli", Result: "error",
			Reason: "relay not configured (no relay_key); subscriptions not revoked",
		})
		return errors.New("relay is not configured (no relay_key in config); subscriptions were not revoked")
	}
	status, _, err := a.relay.do(http.MethodDelete, relayPathPrefix+"/push/subscriptions", nil)
	if err != nil || status/100 != 2 {
		reason := fmt.Sprintf("relay http %d", status)
		if err != nil {
			reason = err.Error()
		}
		a.audit.append(auditEntry{
			Event: "push_notify_revoke_failed", Caller: "oz-local-cli", Result: "error",
			Reason: "relay refused/unreachable revoking push subscriptions: " + reason,
		})
		return fmt.Errorf("relay unreachable or refusing (%s); push subscriptions were NOT revoked", reason)
	}
	if err := a.audit.append(auditEntry{
		Event: "push_notify_revoked", Caller: "oz-local-cli", Result: "ok",
		Reason: "all push subscriptions revoked at the relay",
	}); err != nil {
		return errors.New("push subscriptions revoked at the relay, but the audit log is unwritable")
	}
	return nil
}
