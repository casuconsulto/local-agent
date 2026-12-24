package main

import (
	"bufio"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// the admin channel is how oz issues grants locally (spec section 4,
// issuance channel 1). design choice, phase 2a: a loopback tcp listener
// on its own port (admin_port, default port+1) plus an admin token file
// in the config directory, over a windows named pipe with an ACL.
//
// why: stdlib-only named-pipe ACLs on windows mean hand-rolled
// CreateNamedPipe + SDDL security descriptors that cannot be tested from
// the vm and would fail first on oz's machine — the exact failure shape
// phase 1's install already taught. the token file reuses an ACL story
// that is already proven: install.ps1 locks the config directory to
// SYSTEM, Administrators, and the service account, so only an elevated
// window (oz-as-administrator) or the service itself can read the token.
// a random local process, another user, and oz's own non-elevated
// processes cannot mint grants. someone standing at the open, unlocked
// laptop cannot approve without elevating, which is oz-equivalent.
//
// the admin port is never routed by tailscale serve, which proxies only
// the mcp port. network callers, token or not, cannot reach it. the
// token is generated fresh at every service start, written 0600, and
// removed on clean shutdown; it never appears in argv, config, or audit.

type adminRequest struct {
	Token string        `json:"token"`
	Op    string        `json:"op"` // ping | issue | issue_exec | list | revoke | revoke_all | approve_*
	Grant *grantRequest `json:"grant,omitempty"`
	Exec  *execRequest  `json:"exec,omitempty"` // issue_exec: phase 3 allowlist
	ID    string        `json:"id,omitempty"`
	// phase 2b approve ops: enroll ceremony, approver list/revoke, and
	// signed-message submission (paste fallback; relay is primary).
	Name    string         `json:"name,omitempty"`
	Message *signedMessage `json:"message,omitempty"`
}

type adminResponse struct {
	OK         bool              `json:"ok"`
	Error      string            `json:"error,omitempty"`
	Grant      *grant            `json:"grant,omitempty"`
	Grants     []*grant          `json:"grants,omitempty"`
	ExecGrant  *execGrant        `json:"exec_grant,omitempty"`
	ExecGrants []*execGrant      `json:"exec_grants,omitempty"`
	SSHGrant   *sshGrant         `json:"ssh_grant,omitempty"` // oldest live, compat
	SSHGrants  []*sshGrant       `json:"ssh_grants,omitempty"`
	Revoked    []string          `json:"revoked,omitempty"`
	Enrollment *enrollmentInfo   `json:"enrollment,omitempty"`
	Approvers  []approverSummary `json:"approvers,omitempty"`
	Notify     *notifyInfo       `json:"notify,omitempty"`
	Result     map[string]any    `json:"result,omitempty"`
}

func adminTokenPath(cfg *config) string {
	return filepath.Join(cfg.configDir, "admin.token")
}

type adminServer struct {
	agent   *agent
	token   string
	ln      net.Listener
	limiter *rateLimiter
}

// startAdmin generates the admin token, writes the token file, and starts
// listening on loopback. failure is fatal to serve: an agent that cannot
// take local grants or revoke them is not the gated harness.
func startAdmin(a *agent) (*adminServer, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	token := hex.EncodeToString(buf)
	if err := os.MkdirAll(a.cfg.configDir, 0o700); err != nil {
		return nil, err
	}
	tokenPath := adminTokenPath(a.cfg)
	tmp := tokenPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(token+"\n"), 0o600); err != nil {
		return nil, fmt.Errorf("write admin token file: %w", err)
	}
	if err := os.Rename(tmp, tokenPath); err != nil {
		return nil, fmt.Errorf("write admin token file: %w", err)
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", a.cfg.AdminPort))
	if err != nil {
		os.Remove(tokenPath)
		return nil, fmt.Errorf("admin listen: %w", err)
	}
	if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok {
		a.cfg.AdminPort = tcpAddr.Port // records the ephemeral port when configured 0 (tests)
	}
	s := &adminServer{agent: a, token: token, ln: ln, limiter: newRateLimiter(60)}
	go s.serve()
	return s, nil
}

func (s *adminServer) close() {
	s.ln.Close()
	os.Remove(adminTokenPath(s.agent.cfg))
}

func (s *adminServer) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(conn)
	}
}

func (s *adminServer) handle(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	if !s.limiter.allow() {
		writeAdminResponse(conn, adminResponse{Error: "rate limited"})
		return
	}
	line, err := bufio.NewReader(io.LimitReader(conn, 64<<10)).ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return
	}
	var req adminRequest
	if err := json.Unmarshal(line, &req); err != nil {
		s.agent.audit.append(auditEntry{
			Event: "admin", Caller: "unauthenticated-admin",
			Result: "refused", Reason: "malformed admin request",
		})
		writeAdminResponse(conn, adminResponse{Error: "malformed request"})
		return
	}
	got := hashToken(req.Token)
	want := hashToken(s.token)
	if req.Token == "" || subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		s.agent.audit.append(auditEntry{
			Event: "admin", Caller: "unauthenticated-admin",
			Result: "refused", Reason: "missing or wrong admin token (op " + req.Op + ")",
		})
		writeAdminResponse(conn, adminResponse{Error: "unauthorized: admin token missing or wrong (grant issuance needs an elevated window)"})
		return
	}
	writeAdminResponse(conn, s.dispatch(req))
}

func writeAdminResponse(conn net.Conn, resp adminResponse) {
	data, _ := json.Marshal(resp)
	conn.Write(append(data, '\n'))
}

func (s *adminServer) dispatch(req adminRequest) adminResponse {
	a := s.agent
	switch req.Op {
	case "ping":
		return adminResponse{OK: true}
	case "issue":
		if req.Grant == nil {
			return adminResponse{Error: "issue requires a grant"}
		}
		g, err := a.caps.validateAndBuild(*req.Grant, "oz-local-cli", time.Now())
		if err != nil {
			a.audit.append(auditEntry{
				Event: "admin", Caller: "oz-local-cli", Result: "refused",
				Reason: "grant issuance refused: " + err.Error(),
			})
			return adminResponse{Error: err.Error()}
		}
		a.auditExpired(a.grants.issue(g))
		if err := a.audit.append(auditEntry{
			Event: "grant_issued", GrantID: g.ID, Caller: "oz-local-cli",
			Result: "ok", Reason: g.Reason,
			Args: map[string]any{
				"canonical_hash": g.canonicalHash(),
				"verbs":          strings.Join(g.Verbs, ""),
				"paths":          strings.Join(g.Paths, ","),
				"expires_at":     g.ExpiresAt.UTC().Format(time.RFC3339),
				"hard_delete":    g.HardDelete,
			},
		}); err != nil {
			// fail closed: a grant that cannot be audited does not exist
			a.grants.revoke(g.ID)
			return adminResponse{Error: "audit log unwritable; grant refused (fail closed)"}
		}
		return adminResponse{OK: true, Grant: g}
	case "issue_exec":
		if req.Exec == nil {
			return adminResponse{Error: "issue_exec requires an exec request"}
		}
		g, err := a.caps.validateAndBuildExec(*req.Exec, "oz-local-cli", a.cfg.NodeName, time.Now())
		if err != nil {
			a.audit.append(auditEntry{
				Event: "admin", Caller: "oz-local-cli", Result: "refused",
				Reason: "exec grant issuance refused: " + err.Error(),
			})
			return adminResponse{Error: err.Error()}
		}
		if err := a.issueExecGrant(g, "oz-local-cli", nil); err != nil {
			return adminResponse{Error: err.Error()}
		}
		return adminResponse{OK: true, ExecGrant: g}
	case "list":
		active, expired := a.grants.list()
		a.auditExpired(expired)
		if active == nil {
			active = []*grant{}
		}
		execActive, execExpired := a.exec.list()
		a.auditExecExpired(execExpired)
		if execActive == nil {
			execActive = []*execGrant{}
		}
		sshLive := a.liveSSHGrants()
		var sshFirst *sshGrant
		if len(sshLive) > 0 {
			sshFirst = sshLive[0]
		}
		return adminResponse{OK: true, Grants: active, ExecGrants: execActive, SSHGrant: sshFirst, SSHGrants: sshLive}
	case "revoke":
		revoked, expired := a.grants.revoke(req.ID)
		a.auditExpired(expired)
		if revoked != nil {
			a.audit.append(auditEntry{
				Event: "grant_revoked", GrantID: revoked.ID, Caller: "oz-local-cli",
				Result: "ok", Reason: revoked.Reason,
				Args: map[string]any{"canonical_hash": revoked.canonicalHash()},
			})
			return adminResponse{OK: true, Revoked: []string{revoked.ID}}
		}
		// phase 3: the id may name an exec grant; revoking it kills
		// its running jobs (a revoke that left them alive would not
		// be a revoke).
		execRevoked, execExpired := a.exec.revoke(req.ID)
		a.auditExecExpired(execExpired)
		if execRevoked == nil {
			// phase 3.5/3.6: the id may name a live ssh grant;
			// revoking it removes its key line and kills only
			// its fingerprint-attributed sessions (scoped).
			ended, _, err := a.endSSHGrantByID(req.ID, "revoked", "oz-local-cli", "local revoke", false)
			if ended != nil {
				a.promoteQueue()
				if err != nil {
					return adminResponse{Error: fmt.Sprintf("ssh grant %s ended with partial failure: %v", ended.ID, err)}
				}
				return adminResponse{OK: true, Revoked: []string{ended.ID}}
			}
			return adminResponse{Error: fmt.Sprintf("no live grant %q", req.ID)}
		}
		killed := a.killExecJobsForGrant(execRevoked.ID, "oz-local-cli")
		a.audit.append(auditEntry{
			Event: "exec_grant_revoked", GrantID: execRevoked.ID, Caller: "oz-local-cli",
			Result: "ok", Reason: execRevoked.Reason,
			Args: map[string]any{
				"kind": "exec", "canonical_hash": execRevoked.canonicalHash(),
				"killed_exec_jobs": strings.Join(killed, ","),
			},
		})
		return adminResponse{OK: true, Revoked: []string{execRevoked.ID}}
	case "revoke_all":
		revoked, expired := a.grants.revokeAll()
		a.auditExpired(expired)
		ids := []string{}
		for _, g := range revoked {
			ids = append(ids, g.ID)
		}
		execRevoked, execExpired := a.exec.revokeAll()
		a.auditExecExpired(execExpired)
		execIDs := []string{}
		for _, g := range execRevoked {
			execIDs = append(execIDs, g.ID)
		}
		killed := a.killAllExecJobs("revoke_all", "oz-local-cli")
		sshRevokedIDs := a.endAllSSHGrants("revoked", "oz-local-cli", "local revoke-all (blunt: all sshd sessions)")
		sshRevokedID := strings.Join(sshRevokedIDs, ",")
		execIDs = append(execIDs, sshRevokedIDs...)
		a.approve.mu.Lock()
		cancelledIDs := a.cancelAllProposalsLocked("oz-local-cli", "proposal cancelled by local revoke-all", a.approve.now())
		a.approve.mu.Unlock()
		a.audit.append(auditEntry{
			Event: "grant_revoke_all", Caller: "oz-local-cli", Result: "ok",
			Args: map[string]any{
				"revoked":            strings.Join(ids, ","),
				"revoked_exec":       strings.Join(execIDs, ","),
				"killed_exec_jobs":   strings.Join(killed, ","),
				"revoked_ssh":        sshRevokedID,
				"cancelled_requests": strings.Join(cancelledIDs, ","),
			},
		})
		return adminResponse{OK: true, Revoked: append(ids, execIDs...)}
	case "approve_enroll_start":
		info, err := a.startEnrollment(req.Name)
		if err != nil {
			return adminResponse{Error: err.Error()}
		}
		return adminResponse{OK: true, Enrollment: info}
	case "approve_enroll_status":
		// caller-driven relay cycle so the cli poll also drives pickup
		// if the poller goroutine is not running for any reason.
		a.pollRelayOnce()
		return adminResponse{OK: true, Enrollment: a.enrollmentStatus()}
	case "approve_enroll_confirm":
		ap, err := a.confirmEnrollment()
		if err != nil {
			return adminResponse{Error: err.Error()}
		}
		return adminResponse{OK: true, Approvers: []approverSummary{{
			Name: ap.Name, CredentialID: ap.CredentialID, Alg: ap.Key.Alg,
			Status: ap.Status, EnrolledAt: ap.EnrolledAt, Fingerprint: ap.fingerprint(),
		}}}
	case "approve_enroll_cancel":
		a.cancelEnrollment()
		return adminResponse{OK: true}
	case "approve_list":
		return adminResponse{OK: true, Approvers: a.listApprovers()}
	case "approve_revoke":
		if err := a.revokeApprover(req.Name); err != nil {
			return adminResponse{Error: err.Error()}
		}
		return adminResponse{OK: true, Revoked: []string{req.Name}}
	case "approve_submit":
		if req.Message == nil {
			return adminResponse{Error: "approve_submit requires a message"}
		}
		result, err := a.processSignedMessage(*req.Message, "admin")
		if err != nil {
			return adminResponse{Error: err.Error()}
		}
		return adminResponse{OK: true, Result: result}
	case "approve_notify_code":
		info, err := a.notifyCode()
		if err != nil {
			return adminResponse{Error: err.Error()}
		}
		return adminResponse{OK: true, Notify: info}
	case "approve_notify_revoke":
		if err := a.notifyRevoke(); err != nil {
			return adminResponse{Error: err.Error()}
		}
		return adminResponse{OK: true}
	}
	return adminResponse{Error: fmt.Sprintf("unknown admin op %q", req.Op)}
}

// adminCall is the cli side: read the token file (elevated windows only,
// by config-dir ACL), dial loopback, one request, one response.
func adminCall(cfg *config, req adminRequest) (*adminResponse, error) {
	data, err := os.ReadFile(adminTokenPath(cfg))
	if err != nil {
		return nil, fmt.Errorf("cannot read admin token file %s: %w (is the service running? on windows this needs an elevated powershell)", adminTokenPath(cfg), err)
	}
	req.Token = strings.TrimSpace(string(data))
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", cfg.AdminPort), 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("cannot reach the agent admin channel on 127.0.0.1:%d: %w (is the service running?)", cfg.AdminPort, err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	payload, _ := json.Marshal(req)
	if _, err := conn.Write(append(payload, '\n')); err != nil {
		return nil, err
	}
	line, err := bufio.NewReader(io.LimitReader(conn, 1<<20)).ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return nil, errors.New("admin channel closed without a response")
	}
	var resp adminResponse
	if err := json.Unmarshal(line, &resp); err != nil {
		return nil, fmt.Errorf("malformed admin response: %w", err)
	}
	if !resp.OK {
		return &resp, errors.New(resp.Error)
	}
	return &resp, nil
}
