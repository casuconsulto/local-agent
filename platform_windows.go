//go:build windows

package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// longPath expands 8.3 short names (C:\Users\OZMO~1) to the real path so
// denylist and allow-root checks see what will actually be opened.
func longPath(p string) string {
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	proc := kernel32.NewProc("GetLongPathNameW")
	src, err := syscall.UTF16PtrFromString(p)
	if err != nil {
		return p
	}
	n, _, _ := proc.Call(uintptr(unsafe.Pointer(src)), 0, 0)
	if n == 0 {
		return p
	}
	buf := make([]uint16, n)
	r, _, _ := proc.Call(uintptr(unsafe.Pointer(src)), uintptr(unsafe.Pointer(&buf[0])), uintptr(n))
	if r == 0 || int(r) >= len(buf) {
		return p
	}
	return syscall.UTF16ToString(buf[:r])
}

func powershell(ctx context.Context, script string) ([]byte, error) {
	exe := "powershell.exe"
	if root := os.Getenv("SystemRoot"); root != "" {
		candidate := filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
		if pathExists(candidate) {
			exe = candidate
		}
	}
	return runFixed(ctx, 25*time.Second, exe,
		"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
}

// psJSON parses powershell ConvertTo-Json output that may be a single
// object or an array depending on result count (powershell 5.1 quirk).
func psJSON[T any](data []byte) ([]T, error) {
	data = []byte(strings.TrimSpace(string(data)))
	if len(data) == 0 {
		return nil, nil
	}
	if data[0] == '[' {
		var arr []T
		err := json.Unmarshal(data, &arr)
		return arr, err
	}
	var single T
	if err := json.Unmarshal(data, &single); err != nil {
		return nil, err
	}
	return []T{single}, nil
}

func osSystemInfo() map[string]any {
	info := map[string]any{
		"os": "windows", "arch": runtime.GOARCH, "cpus": runtime.NumCPU(),
		"user": os.Getenv("USERNAME"),
	}
	ctx := context.Background()
	out, err := powershell(ctx, `$os=Get-CimInstance Win32_OperatingSystem; $cs=Get-CimInstance Win32_ComputerSystem; [pscustomobject]@{caption=$os.Caption; version=$os.Version; ram_bytes=[int64]$cs.TotalPhysicalMemory; boot_time=$os.LastBootUpTime.ToString('o')} | ConvertTo-Json -Compress`)
	if err == nil {
		var extra map[string]any
		if json.Unmarshal(out, &extra) == nil {
			for k, v := range extra {
				info[k] = v
			}
			if boot, ok := info["boot_time"].(string); ok {
				if t, err := time.Parse(time.RFC3339, boot); err == nil {
					info["uptime_seconds"] = int64(time.Since(t).Seconds())
				}
			}
		}
	}
	return info
}

func osVolumes(roots []string) ([]volumeInfo, error) {
	out, err := powershell(context.Background(),
		`Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | Select-Object DeviceID,VolumeName,FileSystem,Size,FreeSpace | ConvertTo-Json -Compress`)
	if err != nil {
		return nil, err
	}
	type disk struct {
		DeviceID   string
		VolumeName string
		FileSystem string
		Size       int64
		FreeSpace  int64
	}
	disks, err := psJSON[disk](out)
	if err != nil {
		return nil, err
	}
	var vols []volumeInfo
	for _, d := range disks {
		vols = append(vols, volumeInfo{
			Mount: d.DeviceID + `\`, Label: d.VolumeName, Filesystem: d.FileSystem,
			TotalBytes: d.Size, FreeBytes: d.FreeSpace, UsedBytes: d.Size - d.FreeSpace,
		})
	}
	return vols, nil
}

func osProcesses(ctx context.Context) ([]processInfo, error) {
	out, err := powershell(ctx,
		`Get-Process | Select-Object @{n='pid';e={$_.Id}},@{n='name';e={$_.ProcessName}},@{n='cpu';e={[double]$_.CPU}},@{n='mem';e={[int64]$_.WorkingSet64}},@{n='start';e={try{$_.StartTime.ToString('o')}catch{''}}} | ConvertTo-Json -Compress`)
	if err != nil {
		return nil, err
	}
	type proc struct {
		PID   int     `json:"pid"`
		Name  string  `json:"name"`
		CPU   float64 `json:"cpu"`
		Mem   int64   `json:"mem"`
		Start string  `json:"start"`
	}
	raw, err := psJSON[proc](out)
	if err != nil {
		return nil, err
	}
	procs := make([]processInfo, 0, len(raw))
	for _, p := range raw {
		procs = append(procs, processInfo{PID: p.PID, Name: p.Name, CPUSecond: p.CPU, MemBytes: p.Mem, StartTime: p.Start})
	}
	return procs, nil
}

// osServices reads Win32_Service (name, display, state, and
// StartMode, which Get-Service does not reliably carry on
// powershell 5.1) plus the registry DelayedAutostart flag, so
// start_type distinguishes automatic from automatic (delayed).
// fixed script; no caller input reaches it.
func osServices(ctx context.Context) ([]serviceInfo, error) {
	out, err := powershell(ctx,
		`Get-CimInstance Win32_Service | Select-Object @{n='name';e={$_.Name}},@{n='display';e={$_.DisplayName}},@{n='state';e={$_.State}},@{n='start_mode';e={$_.StartMode}},@{n='delayed';e={[bool](Get-ItemProperty -Path ("HKLM:\SYSTEM\CurrentControlSet\Services\" + $_.Name) -Name DelayedAutostart -ErrorAction SilentlyContinue).DelayedAutostart}} | ConvertTo-Json -Compress`)
	if err != nil {
		return nil, err
	}
	type svc struct {
		Name      string `json:"name"`
		Display   string `json:"display"`
		State     string `json:"state"`
		StartMode string `json:"start_mode"`
		Delayed   bool   `json:"delayed"`
	}
	raw, err := psJSON[svc](out)
	if err != nil {
		return nil, err
	}
	svcs := make([]serviceInfo, 0, len(raw))
	for _, s := range raw {
		svcs = append(svcs, serviceInfo{
			Name: s.Name, DisplayName: s.Display, State: s.State,
			StartType: windowsStartType(s.StartMode, s.Delayed),
		})
	}
	return svcs, nil
}

// windowsStartType normalizes Win32_Service StartMode values.
func windowsStartType(startMode string, delayed bool) string {
	switch strings.ToLower(startMode) {
	case "auto":
		if delayed {
			return "automatic (delayed)"
		}
		return "automatic"
	case "manual":
		return "manual"
	case "disabled":
		return "disabled"
	case "boot":
		return "boot"
	case "system":
		return "system"
	case "":
		return ""
	default:
		return strings.ToLower(startMode)
	}
}

func osListeningPorts(ctx context.Context) ([]portInfo, error) {
	out, err := runFixed(ctx, 15*time.Second, "netstat.exe", "-ano")
	if err != nil {
		return nil, err
	}
	var ports []portInfo
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		proto := strings.ToLower(f[0])
		if proto != "tcp" && proto != "udp" {
			continue
		}
		if proto == "tcp" && (len(f) < 5 || f[3] != "LISTENING") {
			continue
		}
		addr := f[1]
		i := strings.LastIndex(addr, ":")
		if i < 0 {
			continue
		}
		port, err := strconv.Atoi(addr[i+1:])
		if err != nil {
			continue
		}
		pidStr := f[len(f)-1]
		pid, _ := strconv.Atoi(pidStr)
		ports = append(ports, portInfo{Protocol: proto, Address: addr[:i], Port: port, PID: pid})
	}
	return ports, nil
}

// osDiskSuspects resolves profile-relative suspects against the
// configured profile root (oz's profile, recorded by the installer),
// never the service account's own profile: the virtual account's
// USERPROFILE is C:\WINDOWS\ServiceProfiles\local-agent, which made
// every profile suspect report missing in the phase 1 proof drill.
func osDiskSuspects(profileRoot string) []suspectPath {
	profile := profileRoot
	if profile == "" {
		profile = os.Getenv("USERPROFILE")
	}
	local := filepath.Join(profile, "AppData", "Local")
	if profileRoot == "" {
		if v := os.Getenv("LOCALAPPDATA"); v != "" {
			local = v
		}
	}
	win := os.Getenv("SystemRoot")
	if win == "" {
		win = `C:\Windows`
	}
	drive := filepath.VolumeName(win) + `\`
	j := filepath.Join
	return []suspectPath{
		{"downloads", j(profile, "Downloads")},
		{"ollama models", j(profile, ".ollama")},
		{"lm studio models", j(profile, ".lmstudio")},
		{"profile cache", j(profile, ".cache")},
		{"docker data", j(profile, ".docker")},
		{"local temp", j(local, "Temp")},
		{"drivefs cache", j(local, "Google", "DriveFS")},
		{"docker local", j(local, "Docker")},
		{"wsl packages", j(local, "Packages")},
		{"windows temp", j(win, "Temp")},
		{"windows update download", j(win, "SoftwareDistribution", "Download")},
		{"recycle bin", j(drive, "$Recycle.Bin")},
		{"hiberfil", j(drive, "hiberfil.sys")},
		{"pagefile", j(drive, "pagefile.sys")},
		{"memory dump", j(win, "MEMORY.DMP")},
	}
}
