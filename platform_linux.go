//go:build linux

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func longPath(p string) string { return p }

func osSystemInfo() map[string]any {
	info := map[string]any{
		"os": "linux", "arch": runtime.GOARCH, "cpus": runtime.NumCPU(),
		"user": os.Getenv("USER"),
	}
	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "MemTotal:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					if kb, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
						info["ram_bytes"] = kb * 1024
					}
				}
			}
		}
	}
	if data, err := os.ReadFile("/proc/uptime"); err == nil {
		if f := strings.Fields(string(data)); len(f) > 0 {
			if secs, err := strconv.ParseFloat(f[0], 64); err == nil {
				info["uptime_seconds"] = int64(secs)
			}
		}
	}
	if data, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "PRETTY_NAME=") {
				info["os_release"] = strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"`)
			}
		}
	}
	return info
}

func osVolumes(roots []string) ([]volumeInfo, error) {
	seen := map[string]bool{}
	var vols []volumeInfo
	candidates := []string{"/"}
	if home, err := os.UserHomeDir(); err == nil {
		candidates = append(candidates, home)
	}
	candidates = append(candidates, roots...)
	for _, c := range candidates {
		var st syscall.Statfs_t
		if err := syscall.Statfs(c, &st); err != nil {
			continue
		}
		key := fmt.Sprintf("%v", st.Fsid)
		if seen[key] {
			continue
		}
		seen[key] = true
		total := int64(st.Blocks) * int64(st.Bsize)
		free := int64(st.Bavail) * int64(st.Bsize)
		vols = append(vols, volumeInfo{
			Mount: c, TotalBytes: total, FreeBytes: free, UsedBytes: total - free,
		})
	}
	return vols, nil
}

func osProcesses(ctx context.Context) ([]processInfo, error) {
	out, err := runFixed(ctx, 15*time.Second, "ps", "-eo", "pid=,comm=,%cpu=,rss=,etimes=")
	if err != nil {
		return nil, err
	}
	var procs []processInfo
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		pid, _ := strconv.Atoi(f[0])
		rssKB, _ := strconv.ParseInt(f[3], 10, 64)
		etimes, _ := strconv.ParseInt(f[4], 10, 64)
		procs = append(procs, processInfo{
			PID: pid, Name: f[1], MemBytes: rssKB * 1024,
			StartTime: time.Now().Add(-time.Duration(etimes) * time.Second).UTC().Format(time.RFC3339),
		})
	}
	return procs, nil
}

func osServices(ctx context.Context) ([]serviceInfo, error) {
	out, err := runFixed(ctx, 15*time.Second, "systemctl", "list-units", "--type=service", "--all", "--no-pager", "--no-legend", "--plain")
	if err != nil {
		return nil, err
	}
	// start_type from list-unit-files (enabled/disabled/static/
	// masked/...), merged by unit name; a failure here degrades
	// to no start_type, never to no services.
	startTypes := map[string]string{}
	if filesOut, err := runFixed(ctx, 15*time.Second, "systemctl", "list-unit-files", "--type=service", "--no-pager", "--no-legend", "--plain"); err == nil {
		for _, line := range strings.Split(string(filesOut), "\n") {
			f := strings.Fields(line)
			if len(f) >= 2 {
				startTypes[f[0]] = f[1]
			}
		}
	}
	var svcs []serviceInfo
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		svcs = append(svcs, serviceInfo{Name: f[0], State: f[2] + "/" + f[3], StartType: startTypes[f[0]]})
	}
	return svcs, nil
}

func osListeningPorts(ctx context.Context) ([]portInfo, error) {
	out, err := runFixed(ctx, 15*time.Second, "ss", "-tuln")
	if err != nil {
		return nil, err
	}
	var ports []portInfo
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || (f[0] != "tcp" && f[0] != "udp") {
			continue
		}
		addr := f[4]
		i := strings.LastIndex(addr, ":")
		if i < 0 {
			continue
		}
		port, err := strconv.Atoi(addr[i+1:])
		if err != nil {
			continue
		}
		ports = append(ports, portInfo{Protocol: f[0], Address: addr[:i], Port: port})
	}
	return ports, nil
}

func osDiskSuspects(profileRoot string) []suspectPath {
	home := profileRoot
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	j := func(parts ...string) string { return filepath.Join(append([]string{home}, parts...)...) }
	return []suspectPath{
		{"downloads", j("Downloads")},
		{"cache", j(".cache")},
		{"ollama models", j(".ollama")},
		{"lm studio models", j(".lmstudio")},
		{"docker data", j(".docker")},
		{"trash", j(".local", "share", "Trash")},
		{"tmp", "/tmp"},
		{"var log", "/var/log"},
		{"var cache", "/var/cache"},
		{"journal", "/var/log/journal"},
	}
}
