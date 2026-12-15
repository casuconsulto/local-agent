package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// auditEntry is one hash-chained jsonl record. arguments are summarized
// (paths, sizes, names) — file contents never land here.
type auditEntry struct {
	Seq        int64          `json:"seq"`
	Time       string         `json:"ts"`
	Caller     string         `json:"caller"`
	Event      string         `json:"event"` // tool_call | auth | http | grant_issued | grant_revoked | grant_expired | grant_revoke_all | admin
	Tool       string         `json:"tool,omitempty"`
	Verb       string         `json:"verb,omitempty"`
	GrantID    string         `json:"grant_id,omitempty"`
	Args       map[string]any `json:"args,omitempty"`
	Result     string         `json:"result"` // ok | refused | error
	Reason     string         `json:"reason,omitempty"`
	DurationMS int64          `json:"duration_ms,omitempty"`
	PrevHash   string         `json:"prev_hash"`
	Hash       string         `json:"hash"`
}

func (e *auditEntry) computeHash() string {
	clone := *e
	clone.Hash = ""
	data, _ := json.Marshal(&clone)
	sum := sha256.Sum256(append([]byte(e.PrevHash), data...))
	return hex.EncodeToString(sum[:])
}

// auditLog is append-only and hash-chained. writes are fsynced; a failed
// write is an error the caller must treat as refusal (fail closed).
type auditLog struct {
	mu       sync.Mutex
	path     string
	file     *os.File
	seq      int64
	lastHash string
}

func openAuditLog(path string) (*auditLog, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	a := &auditLog{path: path, lastHash: "genesis"}
	// resume the chain from the existing tail, verifying as we go: a
	// corrupt chain at startup means refuse to serve, not start a new one.
	if existing, err := readAuditEntries(path); err == nil {
		if err := verifyEntries(existing); err != nil {
			return nil, fmt.Errorf("existing audit log does not verify: %w", err)
		}
		if n := len(existing); n > 0 {
			a.seq = existing[n-1].Seq
			a.lastHash = existing[n-1].Hash
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	a.file = f
	return a, nil
}

func (a *auditLog) append(e auditEntry) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.file == nil {
		return fmt.Errorf("audit log is closed")
	}
	e.Seq = a.seq + 1
	e.Time = time.Now().UTC().Format(time.RFC3339Nano)
	e.PrevHash = a.lastHash
	e.Hash = e.computeHash()
	data, err := json.Marshal(&e)
	if err != nil {
		return err
	}
	if _, err := a.file.Write(append(data, '\n')); err != nil {
		return err
	}
	if err := a.file.Sync(); err != nil {
		return err
	}
	a.seq = e.Seq
	a.lastHash = e.Hash
	return nil
}

func (a *auditLog) close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.file != nil {
		a.file.Close()
		a.file = nil
	}
}

func readAuditEntries(path string) ([]auditEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var entries []auditEntry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	line := 0
	for sc.Scan() {
		line++
		if len(sc.Bytes()) == 0 {
			continue
		}
		var e auditEntry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		entries = append(entries, e)
	}
	return entries, sc.Err()
}

func verifyEntries(entries []auditEntry) error {
	prev := "genesis"
	for i, e := range entries {
		if e.Seq != int64(i+1) {
			return fmt.Errorf("entry %d: seq %d, want %d", i, e.Seq, i+1)
		}
		if e.PrevHash != prev {
			return fmt.Errorf("entry %d (seq %d): prev_hash mismatch", i, e.Seq)
		}
		if e.computeHash() != e.Hash {
			return fmt.Errorf("entry %d (seq %d): hash mismatch", i, e.Seq)
		}
		prev = e.Hash
	}
	return nil
}

func verifyAuditFile(path string) (int, error) {
	entries, err := readAuditEntries(path)
	if err != nil {
		return 0, err
	}
	if err := verifyEntries(entries); err != nil {
		return len(entries), err
	}
	return len(entries), nil
}
