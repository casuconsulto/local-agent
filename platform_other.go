//go:build !windows && !linux

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
)

func longPath(p string) string { return p }

func osSystemInfo() map[string]any {
	return map[string]any{"os": runtime.GOOS, "arch": runtime.GOARCH, "cpus": runtime.NumCPU()}
}

func osVolumes(roots []string) ([]volumeInfo, error) {
	return nil, errors.New("volume listing unsupported on " + runtime.GOOS)
}

func osProcesses(ctx context.Context) ([]processInfo, error) {
	return nil, errors.New("process listing unsupported on " + runtime.GOOS)
}

func osServices(ctx context.Context) ([]serviceInfo, error) {
	return nil, errors.New("service listing unsupported on " + runtime.GOOS)
}

func osListeningPorts(ctx context.Context) ([]portInfo, error) {
	return nil, errors.New("port listing unsupported on " + runtime.GOOS)
}

func osDiskSuspects(profileRoot string) []suspectPath {
	home := profileRoot
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	return []suspectPath{
		{"downloads", filepath.Join(home, "Downloads")},
		{"cache", filepath.Join(home, ".cache")},
	}
}
