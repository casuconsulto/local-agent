package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// phase 1 exposes read tools only. there is deliberately no write, delete,
// or exec code path in this build: the surface does not exist, which is
// stronger than disabled (spec section 10, phase 1).

type toolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

func schema(props map[string]any, required ...string) map[string]any {
	s := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

func prop(typ, desc string) map[string]any {
	return map[string]any{"type": typ, "description": desc}
}

func toolDefs() []toolDef {
	return []toolDef{
		{"health", "agent version, mode (always R in phase 1), uptime, node name", schema(map[string]any{})},
		{"system_info", "os, arch, cpus, ram, uptime, logged-in user", schema(map[string]any{})},
		{"disk_usage", "per-volume total/used/free; with path, that subtree's size breakdown one level deep",
			schema(map[string]any{"path": prop("string", "optional absolute path inside an allow root")})},
		{"dir_list", "directory entries with size and mtime, paged and capped",
			schema(map[string]any{
				"path":   prop("string", "absolute path inside an allow root"),
				"offset": prop("integer", "paging offset, default 0"),
				"limit":  prop("integer", "page size, capped by config"),
			}, "path")},
		{"file_read", "read a text file, size-capped; binary content and denylisted paths refuse",
			schema(map[string]any{
				"path":      prop("string", "absolute path inside an allow root"),
				"max_bytes": prop("integer", "cap for this read, at most the config cap"),
			}, "path")},
		{"file_stat", "size, mtime, type; sha256 on request",
			schema(map[string]any{
				"path": prop("string", "absolute path inside an allow root"),
				"hash": prop("boolean", "include sha256 (files up to 256MiB)"),
			}, "path")},
		{"process_list", "processes by memory, descending; command lines omitted",
			schema(map[string]any{
				"limit":         prop("integer", "max entries, default 50, max 500"),
				"name_contains": prop("string", "case-insensitive name filter"),
			})},
		{"service_list", "os services and their state",
			schema(map[string]any{
				"state": prop("string", "optional state filter, e.g. Running"),
				"limit": prop("integer", "max entries, default 200, max 1000"),
			})},
		{"diagnose", "fixed read-only diagnostics by name: disk_suspects, recent_large_files, listening_ports. no caller argv, no shell",
			schema(map[string]any{
				"name":      prop("string", "disk_suspects | recent_large_files | listening_ports"),
				"days":      prop("integer", "recent_large_files: modified within N days, default 3, max 90"),
				"min_bytes": prop("integer", "recent_large_files: minimum size, default 100MiB"),
				"limit":     prop("integer", "recent_large_files: max entries, default 20, max 100"),
			}, "name")},
	}
}

var allowedArgs = map[string]map[string]bool{
	"health": {}, "system_info": {},
	"disk_usage":   {"path": true},
	"dir_list":     {"path": true, "offset": true, "limit": true},
	"file_read":    {"path": true, "max_bytes": true},
	"file_stat":    {"path": true, "hash": true},
	"process_list": {"limit": true, "name_contains": true},
	"service_list": {"state": true, "limit": true},
	"diagnose":     {"name": true, "days": true, "min_bytes": true, "limit": true},
}

type agent struct {
	cfg     *config
	policy  *pathPolicy
	audit   *auditLog
	started time.Time
}

func argString(args map[string]any, key string) (string, bool, error) {
	v, ok := args[key]
	if !ok {
		return "", false, nil
	}
	s, ok := v.(string)
	if !ok {
		return "", true, fmt.Errorf("%s must be a string", key)
	}
	if len(s) > 4096 {
		return "", true, fmt.Errorf("%s is too long", key)
	}
	return s, true, nil
}

func argInt(args map[string]any, key string, def, min, max int64) (int64, error) {
	v, ok := args[key]
	if !ok {
		return def, nil
	}
	f, ok := v.(float64)
	if !ok || f != float64(int64(f)) {
		return 0, fmt.Errorf("%s must be an integer", key)
	}
	n := int64(f)
	if n < min || n > max {
		return 0, fmt.Errorf("%s must be between %d and %d", key, min, max)
	}
	return n, nil
}

func argBool(args map[string]any, key string) (bool, error) {
	v, ok := args[key]
	if !ok {
		return false, nil
	}
	b, ok := v.(bool)
	if !ok {
		return false, fmt.Errorf("%s must be a boolean", key)
	}
	return b, nil
}

func (a *agent) callTool(ctx context.Context, name string, args map[string]any) (any, error) {
	allowed, known := allowedArgs[name]
	if !known {
		// includes every C/U/D/exec name: unexposed tools refuse, and the
		// refusal is audited by the caller.
		return nil, fmt.Errorf("unknown tool %q: not exposed in R mode", name)
	}
	for k := range args {
		if !allowed[k] {
			return nil, fmt.Errorf("unknown argument %q for %s", k, name)
		}
	}
	switch name {
	case "health":
		return map[string]any{
			"version": version, "mode": "R", "node": a.cfg.NodeName,
			"uptime_seconds": int64(time.Since(a.started).Seconds()),
			"tools":          len(toolDefs()), "allow_roots": len(a.policy.allowRoots),
		}, nil
	case "system_info":
		return osSystemInfo(), nil
	case "disk_usage":
		return a.diskUsage(ctx, args)
	case "dir_list":
		return a.dirList(args)
	case "file_read":
		return a.fileRead(args)
	case "file_stat":
		return a.fileStat(args)
	case "process_list":
		return a.processList(ctx, args)
	case "service_list":
		return a.serviceList(ctx, args)
	case "diagnose":
		return a.diagnose(ctx, args)
	}
	return nil, fmt.Errorf("unknown tool %q", name)
}

func (a *agent) checkedPathArg(args map[string]any) (string, error) {
	path, present, err := argString(args, "path")
	if err != nil {
		return "", err
	}
	if !present || path == "" {
		return "", errors.New("path is required")
	}
	return a.policy.checkRead(path)
}

func (a *agent) dirList(args map[string]any) (any, error) {
	canon, err := a.checkedPathArg(args)
	if err != nil {
		return nil, err
	}
	offset, err := argInt(args, "offset", 0, 0, 1_000_000)
	if err != nil {
		return nil, err
	}
	limit, err := argInt(args, "limit", int64(a.cfg.MaxDirEntries), 1, int64(a.cfg.MaxDirEntries))
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(canon)
	if err != nil {
		return nil, err
	}
	type entry struct {
		Name    string `json:"name"`
		Path    string `json:"path"`
		IsDir   bool   `json:"is_dir"`
		Size    int64  `json:"size_bytes"`
		ModTime string `json:"mtime"`
	}
	all := make([]entry, 0, len(entries))
	for _, e := range entries {
		full := filepath.Join(canon, e.Name())
		info, err := e.Info()
		if err != nil {
			continue
		}
		all = append(all, entry{e.Name(), full, e.IsDir(), info.Size(), info.ModTime().UTC().Format(time.RFC3339)})
	}
	sort.Slice(all, func(i, j int) bool { return strings.ToLower(all[i].Name) < strings.ToLower(all[j].Name) })
	total := len(all)
	start := int(offset)
	if start > total {
		start = total
	}
	end := start + int(limit)
	if end > total {
		end = total
	}
	return map[string]any{
		"path": canon, "total": total, "offset": start,
		"entries": all[start:end], "truncated": end < total,
	}, nil
}

func (a *agent) fileRead(args map[string]any) (any, error) {
	canon, err := a.checkedPathArg(args)
	if err != nil {
		return nil, err
	}
	maxBytes, err := argInt(args, "max_bytes", a.cfg.MaxFileReadBytes, 1, a.cfg.MaxFileReadBytes)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(canon)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, errors.New("path is a directory; use dir_list")
	}
	f, err := os.Open(canon)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	truncated := int64(len(data)) > maxBytes
	if truncated {
		data = data[:maxBytes]
	}
	if !utf8.Valid(data) || strings.IndexByte(string(data), 0) >= 0 {
		return nil, fmt.Errorf("binary content refused (size %d bytes, mtime %s)",
			info.Size(), info.ModTime().UTC().Format(time.RFC3339))
	}
	return map[string]any{
		"path": canon, "size_bytes": info.Size(),
		"mtime":     info.ModTime().UTC().Format(time.RFC3339),
		"truncated": truncated, "content": string(data),
	}, nil
}

func (a *agent) fileStat(args map[string]any) (any, error) {
	canon, err := a.checkedPathArg(args)
	if err != nil {
		return nil, err
	}
	wantHash, err := argBool(args, "hash")
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(canon)
	if err != nil {
		return nil, err
	}
	out := map[string]any{
		"path": canon, "is_dir": info.IsDir(), "size_bytes": info.Size(),
		"mtime": info.ModTime().UTC().Format(time.RFC3339),
		"mode":  info.Mode().String(),
	}
	if wantHash {
		if info.IsDir() {
			return nil, errors.New("cannot hash a directory")
		}
		if info.Size() > 256<<20 {
			return nil, errors.New("file too large to hash (cap 256MiB)")
		}
		f, err := os.Open(canon)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			return nil, err
		}
		out["sha256"] = hex.EncodeToString(h.Sum(nil))
	}
	return out, nil
}

// subtreeSize walks without following symlinks/junctions, bounded by entry
// count and context. partial=true means a bound was hit, so the number is
// a floor, not the truth.
func subtreeSize(ctx context.Context, root string, maxEntries int) (bytes int64, files int, partial bool) {
	info, err := os.Lstat(root)
	if err != nil {
		return 0, 0, true
	}
	if !info.IsDir() {
		return info.Size(), 1, false
	}
	seen := 0
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			partial = true
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		seen++
		if seen > maxEntries {
			partial = true
			return filepath.SkipAll
		}
		if seen%4096 == 0 && ctx.Err() != nil {
			partial = true
			return filepath.SkipAll
		}
		if d.Type()&fs.ModeSymlink != 0 {
			if li, err := os.Lstat(path); err == nil {
				bytes += li.Size()
			}
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.IsDir() {
			if fi, err := d.Info(); err == nil {
				bytes += fi.Size()
				files++
			}
		}
		return nil
	})
	return bytes, files, partial
}

func (a *agent) diskUsage(ctx context.Context, args map[string]any) (any, error) {
	path, present, err := argString(args, "path")
	if err != nil {
		return nil, err
	}
	if !present || path == "" {
		vols, err := osVolumes(a.policy.allowRoots)
		if err != nil {
			return nil, err
		}
		return map[string]any{"volumes": vols}, nil
	}
	canon, err := a.policy.checkRead(path)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(canon)
	if err != nil {
		return nil, err
	}
	type child struct {
		Name    string `json:"name"`
		Path    string `json:"path"`
		IsDir   bool   `json:"is_dir"`
		Size    int64  `json:"size_bytes"`
		Files   int    `json:"files"`
		Partial bool   `json:"partial,omitempty"`
	}
	children := make([]child, 0, len(entries))
	budget := 300_000
	for _, e := range entries {
		full := filepath.Join(canon, e.Name())
		size, files, partial := subtreeSize(ctx, full, budget)
		budget -= files + 1
		if budget < 0 {
			budget = 0
			partial = true
		}
		children = append(children, child{e.Name(), full, e.IsDir(), size, files, partial})
		if ctx.Err() != nil {
			break
		}
	}
	sort.Slice(children, func(i, j int) bool { return children[i].Size > children[j].Size })
	truncated := false
	if len(children) > 100 {
		children = children[:100]
		truncated = true
	}
	return map[string]any{"path": canon, "children": children, "truncated": truncated}, nil
}

func (a *agent) processList(ctx context.Context, args map[string]any) (any, error) {
	limit, err := argInt(args, "limit", 50, 1, 500)
	if err != nil {
		return nil, err
	}
	filter, _, err := argString(args, "name_contains")
	if err != nil {
		return nil, err
	}
	procs, err := osProcesses(ctx)
	if err != nil {
		return nil, err
	}
	if filter != "" {
		lf := strings.ToLower(filter)
		kept := procs[:0]
		for _, p := range procs {
			if strings.Contains(strings.ToLower(p.Name), lf) {
				kept = append(kept, p)
			}
		}
		procs = kept
	}
	sort.Slice(procs, func(i, j int) bool { return procs[i].MemBytes > procs[j].MemBytes })
	total := len(procs)
	if int64(len(procs)) > limit {
		procs = procs[:limit]
	}
	return map[string]any{"total": total, "processes": procs}, nil
}

func (a *agent) serviceList(ctx context.Context, args map[string]any) (any, error) {
	limit, err := argInt(args, "limit", 200, 1, 1000)
	if err != nil {
		return nil, err
	}
	state, _, err := argString(args, "state")
	if err != nil {
		return nil, err
	}
	svcs, err := osServices(ctx)
	if err != nil {
		return nil, err
	}
	if state != "" {
		kept := svcs[:0]
		for _, s := range svcs {
			if strings.EqualFold(s.State, state) {
				kept = append(kept, s)
			}
		}
		svcs = kept
	}
	sort.Slice(svcs, func(i, j int) bool { return strings.ToLower(svcs[i].Name) < strings.ToLower(svcs[j].Name) })
	total := len(svcs)
	if int64(len(svcs)) > limit {
		svcs = svcs[:limit]
	}
	return map[string]any{"total": total, "services": svcs}, nil
}

func (a *agent) diagnose(ctx context.Context, args map[string]any) (any, error) {
	name, present, err := argString(args, "name")
	if err != nil {
		return nil, err
	}
	if !present {
		return nil, errors.New("name is required")
	}
	switch name {
	case "disk_suspects":
		return a.diagDiskSuspects(ctx)
	case "recent_large_files":
		return a.diagRecentLarge(ctx, args)
	case "listening_ports":
		ports, err := osListeningPorts(ctx)
		if err != nil {
			return nil, err
		}
		sort.Slice(ports, func(i, j int) bool {
			if ports[i].Protocol != ports[j].Protocol {
				return ports[i].Protocol < ports[j].Protocol
			}
			return ports[i].Port < ports[j].Port
		})
		return map[string]any{"ports": ports, "total": len(ports)}, nil
	}
	return nil, fmt.Errorf("unknown diagnostic %q (catalog: disk_suspects, recent_large_files, listening_ports)", name)
}

func (a *agent) diagDiskSuspects(ctx context.Context) (any, error) {
	type suspect struct {
		Label   string `json:"label"`
		Path    string `json:"path"`
		Exists  bool   `json:"exists"`
		Size    int64  `json:"size_bytes,omitempty"`
		Files   int    `json:"files,omitempty"`
		Partial bool   `json:"partial,omitempty"`
		Refused string `json:"refused,omitempty"`
	}
	var out []suspect
	budget := 600_000 // shared across the catalog, so one huge cache cannot starve the rest
	for _, s := range osDiskSuspects() {
		entry := suspect{Label: s.Label, Path: s.Path, Exists: pathExists(s.Path)}
		if entry.Exists {
			canon, err := a.policy.checkDiagnosePath(s.Path)
			if err != nil {
				entry.Refused = err.Error()
			} else {
				entry.Path = canon
				entry.Size, entry.Files, entry.Partial = subtreeSize(ctx, canon, budget)
				budget -= entry.Files + 1
				if budget < 0 {
					budget = 0
				}
			}
		}
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Size > out[j].Size })
	// volumes ride along: suspects mean little without free space context
	vols, _ := osVolumes(a.policy.allowRoots)
	return map[string]any{"suspects": out, "volumes": vols}, nil
}

func (a *agent) diagRecentLarge(ctx context.Context, args map[string]any) (any, error) {
	days, err := argInt(args, "days", 3, 1, 90)
	if err != nil {
		return nil, err
	}
	minBytes, err := argInt(args, "min_bytes", 100<<20, 0, 1<<40)
	if err != nil {
		return nil, err
	}
	limit, err := argInt(args, "limit", 20, 1, 100)
	if err != nil {
		return nil, err
	}
	cutoff := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
	type big struct {
		Path    string `json:"path"`
		Size    int64  `json:"size_bytes"`
		ModTime string `json:"mtime"`
	}
	var found []big
	scanned := 0
	partial := false
	for _, root := range a.policy.allowRoots {
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				if d != nil && d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			scanned++
			if scanned > 300_000 {
				partial = true
				return filepath.SkipAll
			}
			if scanned%4096 == 0 && ctx.Err() != nil {
				partial = true
				return filepath.SkipAll
			}
			if d.IsDir() {
				if _, denied := deniedByName(path); denied && path != root {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Type()&fs.ModeSymlink != 0 {
				return nil
			}
			if _, denied := deniedByName(path); denied {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return nil
			}
			if info.Size() >= minBytes && info.ModTime().After(cutoff) {
				found = append(found, big{path, info.Size(), info.ModTime().UTC().Format(time.RFC3339)})
			}
			return nil
		})
	}
	sort.Slice(found, func(i, j int) bool { return found[i].Size > found[j].Size })
	if int64(len(found)) > limit {
		found = found[:limit]
	}
	if found == nil {
		found = []big{}
	}
	return map[string]any{
		"files": found, "scanned_entries": scanned, "partial": partial,
		"days": days, "min_bytes": minBytes,
	}, nil
}
