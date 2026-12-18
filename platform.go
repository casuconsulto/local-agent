package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// os-specific read surfaces. every implementation is fixed-argv: the caller
// never supplies a program, an argument, or a shell string.

type volumeInfo struct {
	Mount      string `json:"mount"`
	Label      string `json:"label,omitempty"`
	Filesystem string `json:"filesystem,omitempty"`
	TotalBytes int64  `json:"total_bytes"`
	FreeBytes  int64  `json:"free_bytes"`
	UsedBytes  int64  `json:"used_bytes"`
}

type processInfo struct {
	PID       int     `json:"pid"`
	Name      string  `json:"name"`
	CPUSecond float64 `json:"cpu_seconds,omitempty"`
	MemBytes  int64   `json:"mem_bytes,omitempty"`
	StartTime string  `json:"start_time,omitempty"`
}

type serviceInfo struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name,omitempty"`
	State       string `json:"state"`
	// StartType is the autostart mode, so local-agent/sshd/
	// tailscale autostart is verifiable through reads: windows
	// automatic | automatic (delayed) | manual | disabled |
	// boot | system (Win32_Service StartMode + the registry
	// DelayedAutostart flag); linux enabled | disabled | static
	// | masked | ... (systemctl list-unit-files state).
	StartType string `json:"start_type,omitempty"`
}

type portInfo struct {
	Protocol string `json:"protocol"`
	Address  string `json:"address"`
	Port     int    `json:"port"`
	PID      int    `json:"pid,omitempty"`
}

type suspectPath struct {
	Label string
	Path  string
}

// runFixed runs one pre-vetted program with a clean environment and a
// capped output. used only by the diagnose/process/service catalog.
func runFixed(ctx context.Context, timeout time.Duration, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	env := []string{}
	for _, k := range []string{"PATH", "SystemRoot", "WINDIR", "TEMP", "TMP", "HOME", "USERPROFILE", "LOCALAPPDATA", "ProgramData"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	cmd.Env = env
	var buf cappedBuffer
	buf.limit = 4 << 20
	cmd.Stdout = &buf
	var errBuf cappedBuffer
	errBuf.limit = 64 << 10
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		return buf.Bytes(), fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(errBuf.String()))
	}
	return buf.Bytes(), nil
}

type cappedBuffer struct {
	bytes.Buffer
	limit int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if b.Len() >= b.limit {
		return len(p), nil // drain and discard past the cap
	}
	if b.Len()+len(p) > b.limit {
		p = p[:b.limit-b.Len()]
	}
	return b.Buffer.Write(p)
}
