package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// grants are the phase 2 gate: narrow, mortal, memory-only write exposure.
// a grant names verbs (C/U/D separately), path scopes, optional tool
// narrowing, an expiry, and a reason. restarting the agent revokes
// everything; there is no persisted write mode (spec principle 4).
//
// the canonical encoding below is the security boundary phase 2b will
// sign: one deterministic byte form (sorted keys, normalized paths,
// sorted/deduped arrays, every field explicit) used identically by the
// agent, the audit hash, and later the approval page. if two parties
// ever disagree about these bytes, approvals fail closed, never
// approximately (spec section 4, phone approval).

// writeToolVerbs is the complete C/U/D tool surface of phase 2a. exec and
// screenshot are deliberately absent: they are later cuts with their own
// classification arguments, and a grant naming them refuses as unknown.
var writeToolVerbs = map[string]string{
	"file_create": "C",
	"dir_create":  "C",
	"file_write":  "U",
	"file_move":   "U",
	"file_copy":   "U",
	"file_delete": "D",
	"dir_delete":  "D",
}

// always-exposed non-write tools: the 9 reads plus grant_propose/
// grant_status (phase 2b), update_propose (phase 2b.2),
// exec_propose (phase 3), and ssh_propose (phase 3.5); a proposal
// exposes and issues nothing. 14 tools in R mode. the exec job
// tools (exec_start/status/output/kill) are NOT here: they appear
// only under a live exec grant (or, for status/output/kill, while
// a job is still running past expiry). ssh_revoke is not here
// either: only while an ssh grant is live.
var readToolNames = map[string]bool{
	"health": true, "system_info": true, "disk_usage": true,
	"dir_list": true, "file_read": true, "file_stat": true,
	"process_list": true, "service_list": true, "diagnose": true,
	"grant_propose": true, "grant_status": true, "update_propose": true,
	"exec_propose": true, "ssh_propose": true,
}

// grant is one issued write exposure. paths are canonical filesystem
// paths (junctions/symlinks resolved at issuance); the canonical byte
// encoding normalizes them further for comparison and signing.
type grant struct {
	// Kind is the relay payload discriminator (proposal.kind);
	// excluded from canonical bytes, where the field set is fixed.
	Kind           string    `json:"kind,omitempty"`
	ID             string    `json:"id"`
	Verbs          []string  `json:"verbs"`
	Paths          []string  `json:"paths"`
	Tools          []string  `json:"tools,omitempty"`
	URLs           []string  `json:"urls,omitempty"` // screenshot, phase 2.5; refused in 2a
	Headful        bool      `json:"headful,omitempty"`
	HardDelete     bool      `json:"hard_delete,omitempty"`
	Backups        bool      `json:"backups"`
	RecursivePaths []string  `json:"recursive_paths,omitempty"`
	IssuedBy       string    `json:"issued_by"`
	IssuedAt       time.Time `json:"issued_at"`
	ExpiresAt      time.Time `json:"expires_at"`
	Reason         string    `json:"reason"`
}

// grantRequest is what an issuer asks for; the agent fills id and times.
// phase 2b's proposal is this same shape plus a nonce, canonicalized the
// same way before signing.
type grantRequest struct {
	Verbs          []string `json:"verbs"`
	Paths          []string `json:"paths"`
	Tools          []string `json:"tools,omitempty"`
	URLs           []string `json:"urls,omitempty"`
	Headful        bool     `json:"headful,omitempty"`
	HardDelete     bool     `json:"hard_delete,omitempty"`
	Backups        *bool    `json:"backups,omitempty"` // nil = true
	RecursivePaths []string `json:"recursive_paths,omitempty"`
	TTLSeconds     int64    `json:"ttl_seconds,omitempty"` // 0 = config default
	Reason         string   `json:"reason"`
}

func (g *grant) hasVerb(v string) bool {
	for _, x := range g.Verbs {
		if x == v {
			return true
		}
	}
	return false
}

// coversTool reports whether this grant exposes the named write tool:
// verb present, and tool narrowing either absent or naming it.
func (g *grant) coversTool(tool string) bool {
	verb, known := writeToolVerbs[tool]
	if !known || !g.hasVerb(verb) {
		return false
	}
	if len(g.Tools) == 0 {
		return true
	}
	for _, t := range g.Tools {
		if t == tool {
			return true
		}
	}
	return false
}

// coversPath reports whether canonical path p is inside one of the
// grant's path scopes.
func (g *grant) coversPath(p string) bool {
	for _, root := range g.Paths {
		if within(root, p) {
			return true
		}
	}
	return false
}

func (g *grant) expired(now time.Time) bool { return !now.Before(g.ExpiresAt) }

// normalizeCanonicalPath is the pure path normalization used in canonical
// grant bytes: forward slashes, cleaned dot segments, no trailing slash
// (except a root), case-folded on windows. it is a function of the string
// alone so fixtures can pin windows behavior on any os; junction/symlink
// resolution happens before it, in canonicalize(), where the path exists.
func normalizeCanonicalPath(p string, windows bool) string {
	if windows {
		p = strings.ReplaceAll(p, `\`, "/")
	}
	// preserve a windows volume prefix (c:) or unc prefix (//host/share)
	// through path.Clean, which would otherwise eat them.
	prefix := ""
	rest := p
	if windows && len(p) >= 2 && p[1] == ':' {
		prefix, rest = p[:2], p[2:]
	} else if strings.HasPrefix(p, "//") {
		parts := strings.SplitN(strings.TrimPrefix(p, "//"), "/", 3)
		if len(parts) >= 2 {
			prefix = "//" + parts[0] + "/" + parts[1]
			rest = ""
			if len(parts) == 3 {
				rest = "/" + parts[2]
			}
		}
	}
	if rest == "" {
		rest = "/"
	}
	cleaned := path.Clean(rest)
	out := prefix + cleaned
	if windows {
		out = strings.ToLower(out)
	}
	return out
}

func canonicalPathString(p string) string {
	return normalizeCanonicalPath(p, runtime.GOOS == "windows")
}

// pathNormalization names the canonical path form this agent's bytes
// use, declared in the relay proposal payload so the approval page
// re-canonicalizes identically instead of assuming windows. guessing
// wrong fails closed (page refuses to render), which is how the slice
// 3 integration proof found it: a linux agent's mixed-case paths
// lowercased page-side never matched the agent's bytes.
func pathNormalization() string {
	if runtime.GOOS == "windows" {
		return "windows"
	}
	return "posix"
}

func sortedDedup(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// canonicalVerbs orders verbs C,U,D regardless of input order.
func canonicalVerbs(in []string) []string {
	out := []string{}
	for _, v := range []string{"C", "U", "D"} {
		for _, x := range in {
			if x == v {
				out = append(out, v)
				break
			}
		}
	}
	return out
}

// jsonString encodes a string for canonical bytes. HTML escaping is
// OFF: encoding/json's default \u003c-style escapes for <, >, & do not
// exist in the approval page's JSON.stringify, and canonical bytes must
// be identical across agent and page or approvals fail. U+2028/U+2029
// are refused in reasons/denial text at validation time for the same
// reason (go escapes them, JS does not).
func jsonString(s string) string {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.Encode(s)
	return strings.TrimRight(b.String(), "\n")
}

func jsonStringArray(items []string) string {
	parts := make([]string, len(items))
	for i, s := range items {
		parts[i] = jsonString(s)
	}
	return "[" + strings.Join(parts, ",") + "]"
}

// canonicalBytes is the deterministic encoding of the grant: keys sorted,
// every field explicit (empty arrays and false booleans included, so an
// omitted field can never mean two things), paths normalized, arrays
// sorted/deduped, times utc rfc3339. this is what phase 2b signs and
// what the audit hash records in 2a.
func (g *grant) canonicalBytes() []byte {
	return g.canonicalBytesFor(runtime.GOOS == "windows")
}

// canonicalBytesFor is canonicalBytes with explicit path-normalization
// semantics, so windows fixtures pin the exact bytes on any os (the
// approval page always implements the windows form).
func (g *grant) canonicalBytesFor(windows bool) []byte {
	paths := make([]string, len(g.Paths))
	for i, p := range g.Paths {
		paths[i] = normalizeCanonicalPath(p, windows)
	}
	recursive := make([]string, len(g.RecursivePaths))
	for i, p := range g.RecursivePaths {
		recursive[i] = normalizeCanonicalPath(p, windows)
	}
	var b strings.Builder
	b.WriteString("{")
	fmt.Fprintf(&b, `"backups":%t,`, g.Backups)
	fmt.Fprintf(&b, `"expires_at":%s,`, jsonString(g.ExpiresAt.UTC().Format(time.RFC3339)))
	fmt.Fprintf(&b, `"hard_delete":%t,`, g.HardDelete)
	fmt.Fprintf(&b, `"headful":%t,`, g.Headful)
	fmt.Fprintf(&b, `"id":%s,`, jsonString(g.ID))
	fmt.Fprintf(&b, `"issued_at":%s,`, jsonString(g.IssuedAt.UTC().Format(time.RFC3339)))
	fmt.Fprintf(&b, `"issued_by":%s,`, jsonString(g.IssuedBy))
	fmt.Fprintf(&b, `"paths":%s,`, jsonStringArray(sortedDedup(paths)))
	fmt.Fprintf(&b, `"reason":%s,`, jsonString(g.Reason))
	fmt.Fprintf(&b, `"recursive_paths":%s,`, jsonStringArray(sortedDedup(recursive)))
	fmt.Fprintf(&b, `"tools":%s,`, jsonStringArray(sortedDedup(g.Tools)))
	fmt.Fprintf(&b, `"urls":%s,`, jsonStringArray(sortedDedup(g.URLs)))
	fmt.Fprintf(&b, `"verbs":%s`, jsonStringArray(canonicalVerbs(g.Verbs)))
	b.WriteString("}")
	return []byte(b.String())
}

// canonicalHash is sha256 of the canonical bytes, hex. recorded in audit
// entries so the exact issued scope is provable after the fact.
func (g *grant) canonicalHash() string {
	sum := sha256.Sum256(g.canonicalBytes())
	return hex.EncodeToString(sum[:])
}

// grantCaps carries the agent-side limits no issuer can override, local
// cli today, signed phone approval in 2b (spec: hard caps bind the
// signature).
type grantCaps struct {
	maxTTL      time.Duration
	defaultTTL  time.Duration
	policy      *pathPolicy
	profileRoot string // canonical, may be empty
	configDir   string // canonical
}

var knownIssuers = map[string]bool{
	"oz-local-cli":     true,
	"oz-phone-passkey": true, // phase 2b: issued only after passkey signature verifies (approve.go)
}

// validateAndBuild checks a request against the hard caps and returns the
// grant to store. every refusal is an error the issuer sees and the audit
// records; nothing is silently narrowed or widened.
func (c *grantCaps) validateAndBuild(req grantRequest, issuedBy string, now time.Time) (*grant, error) {
	if !knownIssuers[issuedBy] {
		return nil, fmt.Errorf("unknown issuer %q", issuedBy)
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		return nil, errors.New("grant reason is required")
	}
	if len(reason) > 512 {
		return nil, errors.New("grant reason is too long (max 512)")
	}
	if strings.ContainsAny(reason, "\u2028\u2029") {
		return nil, errors.New("grant reason contains U+2028/U+2029, which canonical encoding cannot represent identically across agent and approval page")
	}
	if len(req.URLs) > 0 || req.Headful {
		return nil, errors.New("urls/headful grants are screenshot scope (phase 2.5), not issuable in phase 2a")
	}

	verbs := canonicalVerbs(req.Verbs)
	if len(verbs) == 0 {
		return nil, errors.New("grant must name at least one verb (C, U, D)")
	}
	for _, v := range req.Verbs {
		if v != "C" && v != "U" && v != "D" {
			return nil, fmt.Errorf("unknown verb %q (want subset of C, U, D)", v)
		}
	}

	tools := sortedDedup(req.Tools)
	for _, t := range tools {
		verb, known := writeToolVerbs[t]
		if !known {
			return nil, fmt.Errorf("unknown write tool %q (phase 2a surface: file_create, dir_create, file_write, file_move, file_copy, file_delete, dir_delete; exec and screenshot are later cuts)", t)
		}
		found := false
		for _, v := range verbs {
			if v == verb {
				found = true
			}
		}
		if !found {
			return nil, fmt.Errorf("tool %s needs verb %s, which the grant does not carry; tools only narrow, never widen", t, verb)
		}
	}

	ttl := c.defaultTTL
	if req.TTLSeconds != 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
	if ttl <= 0 {
		return nil, errors.New("grant ttl must be positive")
	}
	if ttl > c.maxTTL {
		return nil, fmt.Errorf("grant ttl %s exceeds the hard maximum %s", ttl, c.maxTTL)
	}

	if len(req.Paths) == 0 {
		return nil, errors.New("grant must name at least one path scope")
	}
	if len(req.Paths) > 16 {
		return nil, errors.New("grant names too many path scopes (max 16)")
	}
	paths := []string{}
	for _, p := range req.Paths {
		canon, err := c.validateGrantPath(p)
		if err != nil {
			return nil, err
		}
		paths = append(paths, canon)
	}
	paths = sortedDedup(paths)

	hasD := false
	for _, v := range verbs {
		if v == "D" {
			hasD = true
		}
	}
	if req.HardDelete && !hasD {
		return nil, errors.New("hard_delete requires the D verb")
	}
	recursive := []string{}
	for _, p := range req.RecursivePaths {
		if !hasD {
			return nil, errors.New("recursive_paths requires the D verb")
		}
		canon, err := canonicalize(expandPath(p))
		if err != nil {
			return nil, fmt.Errorf("recursive path %q: %w", p, err)
		}
		exact := false
		for _, gp := range paths {
			if normalizeForCompare(gp) == normalizeForCompare(canon) {
				exact = true
			}
		}
		if !exact {
			return nil, fmt.Errorf("recursive path %q must exactly name one of the grant paths (spec: recursive requires the grant to name that exact path)", p)
		}
		recursive = append(recursive, canon)
	}
	recursive = sortedDedup(recursive)

	backups := true
	if req.Backups != nil {
		backups = *req.Backups
	}

	id, err := newGrantID(now)
	if err != nil {
		return nil, err
	}
	return &grant{
		Kind:           "grant",
		ID:             id,
		Verbs:          verbs,
		Paths:          paths,
		Tools:          tools,
		URLs:           []string{},
		HardDelete:     req.HardDelete,
		Backups:        backups,
		RecursivePaths: recursive,
		IssuedBy:       issuedBy,
		IssuedAt:       now.UTC().Truncate(time.Second),
		ExpiresAt:      now.UTC().Truncate(time.Second).Add(ttl),
		Reason:         reason,
	}, nil
}

// validateGrantPath enforces the path caps: existing directory, inside an
// allow root, never the config/audit tree or an ancestor of it, never a
// denylisted tree or an ancestor of one, never the whole profile or a
// volume root.
func (c *grantCaps) validateGrantPath(p string) (string, error) {
	if strings.TrimSpace(p) == "" {
		return "", errors.New("grant path is empty")
	}
	canon, err := canonicalize(expandPath(p))
	if err != nil {
		return "", fmt.Errorf("grant path %q: %w", p, err)
	}
	info, err := os.Stat(canon)
	if err != nil {
		return "", fmt.Errorf("grant path %q does not exist; grant scopes name existing directories", p)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("grant path %q is not a directory", p)
	}
	if filepath.Dir(canon) == canon {
		return "", fmt.Errorf("grant path %q is a volume root; grants are narrow", p)
	}
	if c.profileRoot != "" {
		if normalizeForCompare(canon) == normalizeForCompare(c.profileRoot) ||
			within(canon, c.profileRoot) {
			return "", fmt.Errorf("grant path %q is the whole profile or contains it; grants are narrow", p)
		}
	}
	if c.configDir != "" && (within(c.configDir, canon) || within(canon, c.configDir)) {
		return "", fmt.Errorf("grant path %q overlaps the agent config/audit tree", p)
	}
	if why, denied := deniedByName(canon); denied {
		return "", fmt.Errorf("grant path %q is denylisted (%s)", p, why)
	}
	for _, d := range c.policy.denyPaths {
		if within(d, canon) || within(canon, d) {
			return "", fmt.Errorf("grant path %q overlaps a deny path", p)
		}
	}
	inside := false
	for _, root := range c.policy.allowRoots {
		if within(root, canon) {
			inside = true
		}
	}
	if !inside {
		return "", fmt.Errorf("grant path %q is outside the allow roots", p)
	}
	return canon, nil
}

func newGrantID(now time.Time) (string, error) {
	buf := make([]byte, 3)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return fmt.Sprintf("grant-%s-%s", now.UTC().Format("20060102-150405"), hex.EncodeToString(buf)), nil
}

// grantStore is memory-only grant state. a fresh store is R mode, which
// is why restart returns to R by construction.
type grantStore struct {
	mu     sync.Mutex
	grants map[string]*grant
	now    func() time.Time
}

func newGrantStore() *grantStore {
	return &grantStore{grants: map[string]*grant{}, now: time.Now}
}

// pruneLocked removes expired grants and returns them so the caller can
// audit the expiries. expiry is lazy (checked on every use) plus the
// tools/list path, which is every caller-visible surface.
func (s *grantStore) pruneLocked() []*grant {
	now := s.now()
	var expired []*grant
	for id, g := range s.grants {
		if g.expired(now) {
			expired = append(expired, g)
			delete(s.grants, id)
		}
	}
	sort.Slice(expired, func(i, j int) bool { return expired[i].ID < expired[j].ID })
	return expired
}

func (s *grantStore) issue(g *grant) []*grant {
	s.mu.Lock()
	defer s.mu.Unlock()
	expired := s.pruneLocked()
	s.grants[g.ID] = g
	return expired
}

func (s *grantStore) list() (active, expired []*grant) {
	s.mu.Lock()
	defer s.mu.Unlock()
	expired = s.pruneLocked()
	for _, g := range s.grants {
		active = append(active, g)
	}
	sort.Slice(active, func(i, j int) bool { return active[i].ID < active[j].ID })
	return active, expired
}

func (s *grantStore) revoke(id string) (revoked *grant, expired []*grant) {
	s.mu.Lock()
	defer s.mu.Unlock()
	expired = s.pruneLocked()
	revoked = s.grants[id]
	delete(s.grants, id)
	return revoked, expired
}

func (s *grantStore) revokeAll() (revoked, expired []*grant) {
	s.mu.Lock()
	defer s.mu.Unlock()
	expired = s.pruneLocked()
	for _, g := range s.grants {
		revoked = append(revoked, g)
	}
	sort.Slice(revoked, func(i, j int) bool { return revoked[i].ID < revoked[j].ID })
	s.grants = map[string]*grant{}
	return revoked, expired
}

// exposedWriteTools is the set of write tools any live grant exposes.
func (s *grantStore) exposedWriteTools() (tools map[string]bool, expired []*grant) {
	active, expired := s.list()
	tools = map[string]bool{}
	for _, g := range active {
		for tool := range writeToolVerbs {
			if g.coversTool(tool) {
				tools[tool] = true
			}
		}
	}
	return tools, expired
}

// authorize finds a live grant covering tool + every path. one grant must
// cover all endpoints (move/copy), so two narrow grants cannot combine
// into a wider one neither issuer approved.
func (s *grantStore) authorize(tool string, paths ...string) (found *grant, expired []*grant) {
	return s.authorizeWhere(tool, nil, paths...)
}

// authorizeWhere additionally requires pred(g): hard_delete and recursive
// deletes must land on a grant that actually carries those flags, not
// merely the first grant covering the path.
func (s *grantStore) authorizeWhere(tool string, pred func(*grant) bool, paths ...string) (found *grant, expired []*grant) {
	active, expired := s.list()
	for _, g := range active {
		if !g.coversTool(tool) {
			continue
		}
		if pred != nil && !pred(g) {
			continue
		}
		ok := true
		for _, p := range paths {
			if !g.coversPath(p) {
				ok = false
			}
		}
		if ok {
			return g, expired
		}
	}
	return nil, expired
}

func (s *grantStore) activeCount() (int, []*grant) {
	active, expired := s.list()
	return len(active), expired
}
