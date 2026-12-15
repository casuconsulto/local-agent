package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
)

// phase 2a write tools: file operations only, no exec. every call runs
// the same gauntlet, in order, and any failure refuses before touching
// the filesystem:
//
//  1. confirm=true and a non-empty reason (spec principle 5)
//  2. path canonicalization, allow roots, denylist (path policy)
//  3. a live grant covering the tool and every endpoint path
//  4. tool-specific shape checks (exists / does-not-exist / caps)
//  5. a pre-mutation audit entry; if it cannot be written, the mutation
//     does not happen (principle 6: audit failure blocks mutations)
//  6. the filesystem operation, create-only where the verb is C
//
// the caller (server) writes the final audit entry with the outcome.

type callMeta struct {
	verb       string
	grantID    string
	mutation   bool
	preAudited bool
}

func mutationArgs(args map[string]any) (reason string, err error) {
	confirm, err := argBool(args, "confirm")
	if err != nil {
		return "", err
	}
	if !confirm {
		return "", errors.New("confirm=true is required for every mutation")
	}
	reason, present, err := argString(args, "reason")
	if err != nil {
		return "", err
	}
	if !present || strings.TrimSpace(reason) == "" {
		return "", errors.New("a non-empty reason is required for every mutation")
	}
	if len(reason) > 512 {
		return "", errors.New("reason is too long (max 512)")
	}
	return strings.TrimSpace(reason), nil
}

func contentArg(args map[string]any, maxBytes int64, required bool) (string, error) {
	content, present, err := argStringLarge(args, "content", maxBytes)
	if err != nil {
		return "", err
	}
	if required && !present {
		return "", errors.New("content is required")
	}
	if int64(len(content)) > maxBytes {
		return "", fmt.Errorf("content is %d bytes, over the %d byte write cap", len(content), maxBytes)
	}
	if !utf8.ValidString(content) || strings.IndexByte(content, 0) >= 0 {
		return "", errors.New("content must be utf-8 text without nul bytes (binary writes are not a phase 2a surface)")
	}
	return content, nil
}

// argStringLarge is argString without the 4KiB path-oriented cap.
func argStringLarge(args map[string]any, key string, maxBytes int64) (string, bool, error) {
	v, ok := args[key]
	if !ok {
		return "", false, nil
	}
	s, ok := v.(string)
	if !ok {
		return "", true, fmt.Errorf("%s must be a string", key)
	}
	if int64(len(s)) > maxBytes {
		return "", true, fmt.Errorf("%s is %d bytes, over the %d byte cap", key, len(s), maxBytes)
	}
	return s, true, nil
}

// checkedWritePath canonicalizes one endpoint and enforces allow roots +
// denylist. grant scope is checked by authorizeWrite.
func (a *agent) checkedWritePath(args map[string]any, key string) (string, error) {
	path, present, err := argString(args, key)
	if err != nil {
		return "", err
	}
	if !present || path == "" {
		return "", fmt.Errorf("%s is required", key)
	}
	return a.policy.checkWrite(path)
}

// authorizeWrite finds the grant covering tool+paths or refuses. the
// refusal does not distinguish "no grant" from "grant does not cover
// this": both are just not exposed for this call.
func (a *agent) authorizeWrite(tool string, paths ...string) (*grant, error) {
	return a.authorizeWriteWhere(tool, nil, paths...)
}

func (a *agent) authorizeWriteWhere(tool string, pred func(*grant) bool, paths ...string) (*grant, error) {
	g, expired := a.grants.authorizeWhere(tool, pred, paths...)
	a.auditExpired(expired)
	if g == nil {
		return nil, fmt.Errorf("%s is not exposed for that path: no live grant covers it (grants are issued locally by oz)", tool)
	}
	return g, nil
}

// beginMutation writes the pre-mutation audit entry. failure here means
// the mutation must not proceed.
func (a *agent) beginMutation(tool string, g *grant, args map[string]any, reason string) (*callMeta, error) {
	meta := &callMeta{verb: writeToolVerbs[tool], grantID: g.ID, mutation: true}
	entry := auditEntry{
		Event: "tool_call", Tool: tool, Verb: meta.verb, GrantID: g.ID,
		Args: summarizeArgs(args), Result: "started", Reason: reason,
		Caller: a.cfg.TokenID,
	}
	if err := a.audit.append(entry); err != nil {
		return meta, fmt.Errorf("audit log unwritable; mutation refused before touching the filesystem (fail closed): %w", err)
	}
	meta.preAudited = true
	return meta, nil
}

// refuseLink rejects operating on a symlink/reparse point itself: the
// canonical path already resolved its target, and mutating the target
// through a link is exactly the smuggling shape the gate exists to stop.
func refuseLink(canon string) error {
	if info, err := os.Lstat(canon); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("path is a symlink/reparse point; refusing to mutate through it")
	}
	return nil
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (a *agent) fileCreate(args map[string]any) (any, *callMeta, error) {
	reason, err := mutationArgs(args)
	if err != nil {
		return nil, &callMeta{verb: "C", mutation: true}, err
	}
	canon, err := a.checkedWritePath(args, "path")
	if err != nil {
		return nil, &callMeta{verb: "C", mutation: true}, err
	}
	content, err := contentArg(args, a.cfg.MaxWriteBytes, false)
	if err != nil {
		return nil, &callMeta{verb: "C", mutation: true}, err
	}
	g, err := a.authorizeWrite("file_create", canon)
	if err != nil {
		return nil, &callMeta{verb: "C", mutation: true}, err
	}
	parent := filepath.Dir(canon)
	if info, err := os.Stat(parent); err != nil || !info.IsDir() {
		return nil, &callMeta{verb: "C", mutation: true, grantID: g.ID},
			errors.New("parent directory does not exist; file_create does not create parents (dir_create does, one level)")
	}
	meta, err := a.beginMutation("file_create", g, args, reason)
	if err != nil {
		return nil, meta, err
	}
	f, err := os.OpenFile(canon, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		if os.IsExist(err) {
			return nil, meta, errors.New("path already exists; file_create is create-only (that would be U, use file_write under a U grant)")
		}
		return nil, meta, err
	}
	if _, err := f.WriteString(content); err != nil {
		f.Close()
		os.Remove(canon) // our own just-created partial file
		return nil, meta, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(canon)
		return nil, meta, err
	}
	if err := f.Close(); err != nil {
		return nil, meta, err
	}
	return map[string]any{
		"path": canon, "size_bytes": len(content), "sha256": sha256Hex([]byte(content)),
		"grant_id": g.ID,
	}, meta, nil
}

func (a *agent) dirCreate(args map[string]any) (any, *callMeta, error) {
	reason, err := mutationArgs(args)
	if err != nil {
		return nil, &callMeta{verb: "C", mutation: true}, err
	}
	canon, err := a.checkedWritePath(args, "path")
	if err != nil {
		return nil, &callMeta{verb: "C", mutation: true}, err
	}
	g, err := a.authorizeWrite("dir_create", canon)
	if err != nil {
		return nil, &callMeta{verb: "C", mutation: true}, err
	}
	meta, err := a.beginMutation("dir_create", g, args, reason)
	if err != nil {
		return nil, meta, err
	}
	if err := os.Mkdir(canon, 0o755); err != nil {
		if os.IsExist(err) {
			return nil, meta, errors.New("path already exists; dir_create is create-only")
		}
		return nil, meta, err
	}
	return map[string]any{"path": canon, "grant_id": g.ID}, meta, nil
}

func (a *agent) fileWrite(args map[string]any) (any, *callMeta, error) {
	reason, err := mutationArgs(args)
	if err != nil {
		return nil, &callMeta{verb: "U", mutation: true}, err
	}
	canon, err := a.checkedWritePath(args, "path")
	if err != nil {
		return nil, &callMeta{verb: "U", mutation: true}, err
	}
	content, err := contentArg(args, a.cfg.MaxWriteBytes, true)
	if err != nil {
		return nil, &callMeta{verb: "U", mutation: true}, err
	}
	g, err := a.authorizeWrite("file_write", canon)
	if err != nil {
		return nil, &callMeta{verb: "U", mutation: true}, err
	}
	meta := &callMeta{verb: "U", mutation: true, grantID: g.ID}
	info, err := os.Stat(canon)
	if err != nil {
		return nil, meta, errors.New("path does not exist; file_write replaces an existing file (creation is file_create under a C grant)")
	}
	if info.IsDir() {
		return nil, meta, errors.New("path is a directory")
	}
	if err := refuseLink(canon); err != nil {
		return nil, meta, err
	}
	meta, err = a.beginMutation("file_write", g, args, reason)
	if err != nil {
		return nil, meta, err
	}
	backupPath := ""
	if g.Backups {
		backupPath, err = makeBackup(canon)
		if err != nil {
			return nil, meta, fmt.Errorf("backup failed, write refused: %w", err)
		}
	}
	if err := atomicReplace(canon, []byte(content), info.Mode().Perm()); err != nil {
		return nil, meta, err
	}
	out := map[string]any{
		"path": canon, "size_bytes": len(content), "sha256": sha256Hex([]byte(content)),
		"grant_id": g.ID,
	}
	if backupPath != "" {
		out["backup_path"] = backupPath
	}
	return out, meta, nil
}

// makeBackup copies canon to a timestamped sibling, create-only.
func makeBackup(canon string) (string, error) {
	src, err := os.Open(canon)
	if err != nil {
		return "", err
	}
	defer src.Close()
	info, err := src.Stat()
	if err != nil {
		return "", err
	}
	for i := 0; i < 10; i++ {
		stamp := time.Now().UTC().Format("20060102-150405")
		backup := fmt.Sprintf("%s.bak-%s", canon, stamp)
		if i > 0 {
			backup = fmt.Sprintf("%s.bak-%s-%d", canon, stamp, i)
		}
		dst, err := os.OpenFile(backup, os.O_CREATE|os.O_EXCL|os.O_WRONLY, info.Mode().Perm())
		if err != nil {
			if os.IsExist(err) {
				continue
			}
			return "", err
		}
		if _, err := io.Copy(dst, src); err != nil {
			dst.Close()
			os.Remove(backup)
			return "", err
		}
		if err := dst.Sync(); err != nil {
			dst.Close()
			os.Remove(backup)
			return "", err
		}
		if err := dst.Close(); err != nil {
			return "", err
		}
		return backup, nil
	}
	return "", errors.New("could not find a free backup name")
}

// atomicReplace writes via a temp file in the same directory and renames
// over the target, so a crash mid-write never leaves a torn file.
func atomicReplace(canon string, content []byte, perm os.FileMode) error {
	dir := filepath.Dir(canon)
	tmp, err := os.CreateTemp(dir, ".local-agent-write-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after a successful rename
	if _, err := tmp.Write(content); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if perm != 0 {
		os.Chmod(tmpName, perm)
	}
	return os.Rename(tmpName, canon)
}

func (a *agent) fileMoveCopy(args map[string]any, tool string) (any, *callMeta, error) {
	reason, err := mutationArgs(args)
	if err != nil {
		return nil, &callMeta{verb: "U", mutation: true}, err
	}
	src, err := a.checkedWritePath(args, "source_path")
	if err != nil {
		return nil, &callMeta{verb: "U", mutation: true}, err
	}
	dst, err := a.checkedWritePath(args, "dest_path")
	if err != nil {
		return nil, &callMeta{verb: "U", mutation: true}, err
	}
	g, err := a.authorizeWrite(tool, src, dst)
	if err != nil {
		return nil, &callMeta{verb: "U", mutation: true}, err
	}
	meta := &callMeta{verb: "U", mutation: true, grantID: g.ID}
	if normalizeForCompare(src) == normalizeForCompare(dst) {
		return nil, meta, errors.New("source and dest are the same path")
	}
	info, err := os.Stat(src)
	if err != nil {
		return nil, meta, errors.New("source does not exist")
	}
	if err := refuseLink(src); err != nil {
		return nil, meta, err
	}
	if _, err := os.Lstat(dst); err == nil {
		return nil, meta, errors.New("dest already exists; move/copy never overwrite (delete or write it under its own verb first)")
	}
	if parent := filepath.Dir(dst); true {
		if pi, err := os.Stat(parent); err != nil || !pi.IsDir() {
			return nil, meta, errors.New("dest parent directory does not exist")
		}
	}
	if tool == "file_copy" {
		if info.IsDir() {
			return nil, meta, errors.New("file_copy copies files, not directories")
		}
		if info.Size() > a.cfg.MaxCopyBytes {
			return nil, meta, fmt.Errorf("source is %d bytes, over the %d byte copy cap", info.Size(), a.cfg.MaxCopyBytes)
		}
	}
	meta, err = a.beginMutation(tool, g, args, reason)
	if err != nil {
		return nil, meta, err
	}
	if tool == "file_move" {
		if err := os.Rename(src, dst); err != nil {
			return nil, meta, fmt.Errorf("move failed (cross-volume moves refuse rather than silently becoming copy+delete): %w", err)
		}
		return map[string]any{"source_path": src, "dest_path": dst, "grant_id": g.ID}, meta, nil
	}
	n, err := copyFileCreateOnly(src, dst, info.Mode().Perm())
	if err != nil {
		return nil, meta, err
	}
	return map[string]any{"source_path": src, "dest_path": dst, "size_bytes": n, "grant_id": g.ID}, meta, nil
}

func copyFileCreateOnly(src, dst string, perm os.FileMode) (int64, error) {
	in, err := os.Open(src)
	if err != nil {
		return 0, err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(out, in)
	if err != nil {
		out.Close()
		os.Remove(dst)
		return 0, err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		os.Remove(dst)
		return 0, err
	}
	if err := out.Close(); err != nil {
		return 0, err
	}
	return n, nil
}

func (a *agent) fileDelete(args map[string]any) (any, *callMeta, error) {
	reason, err := mutationArgs(args)
	if err != nil {
		return nil, &callMeta{verb: "D", mutation: true}, err
	}
	canon, err := a.checkedWritePath(args, "path")
	if err != nil {
		return nil, &callMeta{verb: "D", mutation: true}, err
	}
	hard, err := argBool(args, "hard_delete")
	if err != nil {
		return nil, &callMeta{verb: "D", mutation: true}, err
	}
	var pred func(*grant) bool
	if hard {
		pred = func(g *grant) bool { return g.HardDelete }
	}
	g, err := a.authorizeWriteWhere("file_delete", pred, canon)
	if err != nil {
		if hard {
			return nil, &callMeta{verb: "D", mutation: true},
				errors.New("hard delete requires a live grant issued with hard_delete covering that path; trash delete is the default")
		}
		return nil, &callMeta{verb: "D", mutation: true}, err
	}
	meta := &callMeta{verb: "D", mutation: true, grantID: g.ID}
	info, err := os.Stat(canon)
	if err != nil {
		return nil, meta, errors.New("path does not exist")
	}
	if info.IsDir() {
		return nil, meta, errors.New("path is a directory; use dir_delete")
	}
	if err := refuseLink(canon); err != nil {
		return nil, meta, err
	}
	meta, err = a.beginMutation("file_delete", g, args, reason)
	if err != nil {
		return nil, meta, err
	}
	if hard {
		if err := os.Remove(canon); err != nil {
			return nil, meta, err
		}
		return map[string]any{"path": canon, "hard_deleted": true, "grant_id": g.ID}, meta, nil
	}
	trashPath, err := a.moveToTrash(canon, g, reason)
	if err != nil {
		return nil, meta, err
	}
	return map[string]any{"path": canon, "trash_path": trashPath, "grant_id": g.ID}, meta, nil
}

func (a *agent) dirDelete(args map[string]any) (any, *callMeta, error) {
	reason, err := mutationArgs(args)
	if err != nil {
		return nil, &callMeta{verb: "D", mutation: true}, err
	}
	canon, err := a.checkedWritePath(args, "path")
	if err != nil {
		return nil, &callMeta{verb: "D", mutation: true}, err
	}
	recursive, err := argBool(args, "recursive")
	if err != nil {
		return nil, &callMeta{verb: "D", mutation: true}, err
	}
	hard, err := argBool(args, "hard_delete")
	if err != nil {
		return nil, &callMeta{verb: "D", mutation: true}, err
	}
	pred := func(g *grant) bool {
		if hard && !g.HardDelete {
			return false
		}
		if recursive {
			for _, rp := range g.RecursivePaths {
				if normalizeForCompare(rp) == normalizeForCompare(canon) {
					return true
				}
			}
			return false
		}
		return true
	}
	g, err := a.authorizeWriteWhere("dir_delete", pred, canon)
	if err != nil {
		if hard || recursive {
			return nil, &callMeta{verb: "D", mutation: true},
				errors.New("recursive/hard dir_delete requires a live grant naming this exact path in recursive_paths (and hard_delete for permanent delete)")
		}
		return nil, &callMeta{verb: "D", mutation: true}, err
	}
	meta := &callMeta{verb: "D", mutation: true, grantID: g.ID}
	info, err := os.Stat(canon)
	if err != nil {
		return nil, meta, errors.New("path does not exist")
	}
	if !info.IsDir() {
		return nil, meta, errors.New("path is not a directory; use file_delete")
	}
	if err := refuseLink(canon); err != nil {
		return nil, meta, err
	}
	// never delete an allow root or the profile itself, grant or not
	for _, root := range a.policy.allowRoots {
		if normalizeForCompare(canon) == normalizeForCompare(root) {
			return nil, meta, errors.New("refusing to delete an allow root itself")
		}
	}
	if a.caps.profileRoot != "" &&
		normalizeForCompare(canon) == normalizeForCompare(a.caps.profileRoot) {
		return nil, meta, errors.New("refusing to delete the profile root")
	}
	if recursive {
		if err := refuseTreeLinks(canon); err != nil {
			return nil, meta, err
		}
	}
	meta, err = a.beginMutation("dir_delete", g, args, reason)
	if err != nil {
		return nil, meta, err
	}
	if !recursive {
		// os.Remove on a non-empty dir fails, which is the spec shape:
		// empty dirs by default. hard/trash are the same for an empty dir
		// except trash keeps a metadata record.
		if hard {
			if err := os.Remove(canon); err != nil {
				return nil, meta, fmt.Errorf("dir_delete (empty dirs only without recursive): %w", err)
			}
			return map[string]any{"path": canon, "hard_deleted": true, "grant_id": g.ID}, meta, nil
		}
		entries, err := os.ReadDir(canon)
		if err != nil {
			return nil, meta, err
		}
		if len(entries) > 0 {
			return nil, meta, errors.New("directory is not empty; recursive dir_delete requires the grant to name this exact path in recursive_paths")
		}
		trashPath, err := a.moveToTrash(canon, g, reason)
		if err != nil {
			return nil, meta, err
		}
		return map[string]any{"path": canon, "trash_path": trashPath, "grant_id": g.ID}, meta, nil
	}
	if hard {
		if err := os.RemoveAll(canon); err != nil {
			return nil, meta, err
		}
		return map[string]any{"path": canon, "hard_deleted": true, "recursive": true, "grant_id": g.ID}, meta, nil
	}
	trashPath, err := a.moveToTrash(canon, g, reason)
	if err != nil {
		return nil, meta, err
	}
	return map[string]any{"path": canon, "trash_path": trashPath, "recursive": true, "grant_id": g.ID}, meta, nil
}

// refuseTreeLinks refuses a recursive delete whose tree contains a
// symlink/reparse point anywhere: the delete must never be able to reach
// outside the named tree through a link.
func refuseTreeLinks(root string) error {
	return filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if p != root && info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("tree contains a symlink/reparse point at %s; refusing recursive delete", p)
		}
		return nil
	})
}

// moveToTrash renames canon into the agent trash dir under a unique
// stamped folder with a metadata sidecar recording where it came from,
// which grant deleted it, and why. cross-volume falls back to
// copy-verify-remove for files; directories must rename (same volume in
// practice: trash lives in ProgramData, allow roots in the profile).
func (a *agent) moveToTrash(canon string, g *grant, reason string) (string, error) {
	if err := os.MkdirAll(a.cfg.TrashDir, 0o700); err != nil {
		return "", err
	}
	buf := make([]byte, 4)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	stamp := time.Now().UTC().Format("20060102-150405") + "-" + hex.EncodeToString(buf)
	holder := filepath.Join(a.cfg.TrashDir, stamp)
	if err := os.Mkdir(holder, 0o700); err != nil {
		return "", err
	}
	dest := filepath.Join(holder, filepath.Base(canon))
	if err := os.Rename(canon, dest); err != nil {
		info, statErr := os.Stat(canon)
		if statErr != nil || info.IsDir() {
			os.Remove(holder)
			return "", fmt.Errorf("move to trash failed: %w", err)
		}
		if _, copyErr := copyFileCreateOnly(canon, dest, info.Mode().Perm()); copyErr != nil {
			os.Remove(holder)
			return "", fmt.Errorf("move to trash failed: %w (copy fallback: %v)", err, copyErr)
		}
		if rmErr := os.Remove(canon); rmErr != nil {
			return "", fmt.Errorf("copied to trash but could not remove original: %w", rmErr)
		}
	}
	meta := fmt.Sprintf("original_path: %s\ndeleted_at: %s\ngrant_id: %s\nreason: %s\n",
		canon, time.Now().UTC().Format(time.RFC3339), g.ID, reason)
	// metadata is best-effort provenance; the audit log is the record
	os.WriteFile(filepath.Join(holder, "trash-meta.txt"), []byte(meta), 0o600)
	return dest, nil
}
