//go:build windows

package main

// native win32 prompt window via syscall, stdlib only. masked
// edits for secret fields, no clipboard use, wm_close and
// expiry both cancel. plaintext lives in edit controls until
// submit reads them, then controls are cleared before destroy.

import (
	"fmt"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var (
	vfUser32   = syscall.NewLazyDLL("user32.dll")
	vfKernel32 = syscall.NewLazyDLL("kernel32.dll")

	procRegisterClassExW  = vfUser32.NewProc("RegisterClassExW")
	procCreateWindowExW   = vfUser32.NewProc("CreateWindowExW")
	procDefWindowProcW    = vfUser32.NewProc("DefWindowProcW")
	procGetMessageW       = vfUser32.NewProc("GetMessageW")
	procTranslateMessage  = vfUser32.NewProc("TranslateMessage")
	procDispatchMessageW  = vfUser32.NewProc("DispatchMessageW")
	procPostQuitMessage   = vfUser32.NewProc("PostQuitMessage")
	procShowWindow        = vfUser32.NewProc("ShowWindow")
	procUpdateWindow      = vfUser32.NewProc("UpdateWindow")
	procSetFocus          = vfUser32.NewProc("SetFocus")
	procSetForeground     = vfUser32.NewProc("SetForegroundWindow")
	procDestroyWindow     = vfUser32.NewProc("DestroyWindow")
	procGetWindowTextW    = vfUser32.NewProc("GetWindowTextW")
	procGetWindowTextLenW = vfUser32.NewProc("GetWindowTextLengthW")
	procSetWindowTextW    = vfUser32.NewProc("SetWindowTextW")
	procSetTimer          = vfUser32.NewProc("SetTimer")
	procKillTimer         = vfUser32.NewProc("KillTimer")
	procGetModuleHandleW  = vfKernel32.NewProc("GetModuleHandleW")
)

const (
	wsOverlapped  = 0x00000000
	wsCaption     = 0x00C00000
	wsSysMenu     = 0x00080000
	wsVisible     = 0x10000000
	wsChild       = 0x40000000
	wsBorder      = 0x00800000
	wsVScroll     = 0x00200000
	wsTabStop     = 0x00010000
	esPassword    = 0x00000020
	esMultiline   = 0x00000004
	esAutoVScroll = 0x00000040
	esAutoHScroll = 0x00000080
	ssLeft        = 0x00000000
	bsPushButton  = 0x00000000
	bsDefPush     = 0x00000001
	wmDestroy     = 0x0002
	wmClose       = 0x0010
	wmCommand     = 0x0111
	wmTimer       = 0x0113
	swShow        = 5
	cwUseDefault  = ^uintptr(0x7fffffff) // -2147483648 as uintptr bits
	idSubmit      = 1001
	idCancel      = 1002
	idStatus      = 1003
	timerID       = 1
)

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type msgW struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	ptX     int32
	ptY     int32
}

type vaultWindow struct {
	m         *vaultManifest
	hwnd      uintptr
	edits     []uintptr
	status    uintptr
	values    map[string]string
	submitted bool
	done      bool
	expiresAt time.Time
}

var activeVaultWindow *vaultWindow

func utf16(s string) *uint16 {
	p, _ := syscall.UTF16PtrFromString(s)
	return p
}

func createControl(class, text string, style uintptr, x, y, w, h int, parent uintptr, id uintptr) uintptr {
	hwnd, _, _ := procCreateWindowExW.Call(
		0, uintptr(unsafe.Pointer(utf16(class))),
		uintptr(unsafe.Pointer(utf16(text))),
		style, uintptr(x), uintptr(y), uintptr(w), uintptr(h),
		parent, id, 0, 0)
	return hwnd
}

func windowText(hwnd uintptr) string {
	n, _, _ := procGetWindowTextLenW.Call(hwnd)
	if n == 0 {
		return ""
	}
	buf := make([]uint16, n+1)
	procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), n+1)
	return syscall.UTF16ToString(buf)
}

func vaultWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	w := activeVaultWindow
	switch msg {
	case wmCommand:
		if w == nil {
			break
		}
		switch wParam & 0xffff {
		case idSubmit:
			values := map[string]string{}
			for i, f := range w.m.Fields {
				values[f.Name] = windowText(w.edits[i])
			}
			for _, f := range w.m.Fields {
				if f.Required && strings.TrimSpace(values[f.Name]) == "" {
					label := f.Label
					if label == "" {
						label = f.Name
					}
					procSetWindowTextW.Call(w.status,
						uintptr(unsafe.Pointer(utf16(label+" is required"))))
					return 0
				}
			}
			w.values = values
			w.submitted = true
			// clear controls before destroy: plaintext out of ui
			for _, e := range w.edits {
				procSetWindowTextW.Call(e, uintptr(unsafe.Pointer(utf16(""))))
			}
			procDestroyWindow.Call(hwnd)
			return 0
		case idCancel:
			for _, e := range w.edits {
				procSetWindowTextW.Call(e, uintptr(unsafe.Pointer(utf16(""))))
			}
			procDestroyWindow.Call(hwnd)
			return 0
		}
	case wmTimer:
		if w != nil && time.Now().After(w.expiresAt) {
			procDestroyWindow.Call(hwnd) // expiry cancels
			return 0
		}
	case wmClose:
		procDestroyWindow.Call(hwnd)
		return 0
	case wmDestroy:
		procKillTimer.Call(hwnd, timerID)
		procPostQuitMessage.Call(0)
		return 0
	}
	ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return ret
}

func showVaultPromptWindow(m *vaultManifest, consequence string) (map[string]string, bool, error) {
	w := &vaultWindow{
		m: m, values: map[string]string{},
		expiresAt: time.Unix(m.ExpiresAt, 0),
	}
	activeVaultWindow = w
	defer func() { activeVaultWindow = nil }()

	hInstance, _, _ := procGetModuleHandleW.Call(0)
	className := utf16("LocalAgentVaultPrompt")
	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   syscall.NewCallback(vaultWndProc),
		hInstance:     hInstance,
		hbrBackground: 6, // COLOR_WINDOW+1
		lpszClassName: className,
	}
	procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	headerLines := 5
	fieldH := 0
	for _, f := range m.Fields {
		fieldH += 24
		if f.Kind == "multiline" || f.Kind == "textarea" {
			fieldH += 64
		} else {
			fieldH += 28
		}
	}
	height := 40 + headerLines*18 + fieldH + 90
	hwnd, _, err := procCreateWindowExW.Call(
		0x00000008|0x00000080, // WS_EX_TOPMOST | WS_EX_TOOLWINDOW: visible, never buried
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(utf16("vault fill - "+m.Name))),
		wsOverlapped|wsCaption|wsSysMenu,
		cwUseDefault, cwUseDefault, 560, uintptr(height),
		0, 0, hInstance, 0)
	if hwnd == 0 {
		return nil, false, fmt.Errorf("create prompt window: %v", err)
	}
	w.hwnd = hwnd
	y := 12
	static := func(text string, h int) {
		createControl("STATIC", text, wsChild|wsVisible|ssLeft, 16, y, 512, h, hwnd, 0)
		y += h + 4
	}
	static("purpose: "+m.Purpose, 18)
	static("recipient: "+m.Recipient, 18)
	static("scope: "+m.scopeCanonical, 18)
	static(consequence, 36)
	for _, f := range m.Fields {
		label := f.Label
		if label == "" {
			label = f.Name
		}
		if !f.Required {
			label += " (optional)"
		}
		static(label, 18)
		var edit uintptr
		if f.Kind == "multiline" || f.Kind == "textarea" {
			edit = createControl("EDIT", "",
				wsChild|wsVisible|wsBorder|wsVScroll|wsTabStop|esMultiline|esAutoVScroll,
				16, y, 512, 64, hwnd, 0)
			y += 70
		} else {
			style := uintptr(wsChild | wsVisible | wsBorder | wsTabStop | esAutoHScroll)
			if f.Kind == "secret" || f.Kind == "single-line" {
				style |= esPassword
			}
			edit = createControl("EDIT", "", style, 16, y, 512, 26, hwnd, 0)
			y += 32
		}
		w.edits = append(w.edits, edit)
	}
	w.status = createControl("STATIC", "", wsChild|wsVisible|ssLeft, 16, y, 512, 18, hwnd, idStatus)
	y += 26
	createControl("BUTTON", "seal and send", wsChild|wsVisible|wsTabStop|bsDefPush,
		16, y, 160, 32, hwnd, idSubmit)
	createControl("BUTTON", "cancel", wsChild|wsVisible|wsTabStop|bsPushButton,
		190, y, 120, 32, hwnd, idCancel)

	procSetTimer.Call(hwnd, timerID, 1000, 0)
	procShowWindow.Call(hwnd, swShow)
	procUpdateWindow.Call(hwnd)
	procSetForeground.Call(hwnd)
	if len(w.edits) > 0 {
		procSetFocus.Call(w.edits[0])
	}
	var msg msgW
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}
	return w.values, w.submitted, nil
}
