package vault

import (
	"errors"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

var (
	user32          = syscall.NewLazyDLL("user32.dll")
	kernel32        = syscall.NewLazyDLL("kernel32.dll")
	pOpenClipboard  = user32.NewProc("OpenClipboard")
	pCloseClipboard = user32.NewProc("CloseClipboard")
	pEmptyClipboard = user32.NewProc("EmptyClipboard")
	pSetClipboard   = user32.NewProc("SetClipboardData")
	pRegisterFormat = user32.NewProc("RegisterClipboardFormatW")
	pSequenceNumber = user32.NewProc("GetClipboardSequenceNumber")
	pGlobalAlloc    = kernel32.NewProc("GlobalAlloc")
	pGlobalLock     = kernel32.NewProc("GlobalLock")
	pGlobalUnlock   = kernel32.NewProc("GlobalUnlock")
	pGlobalFree     = kernel32.NewProc("GlobalFree")
	pMoveMemory     = kernel32.NewProc("RtlMoveMemory")
	errNoClipboard  = errors.New("the clipboard is in use by another program: try again")
)

const (
	cfUnicodeText = 13
	gmemMoveable  = 0x0002
)

var (
	pCreateWindow  = user32.NewProc("CreateWindowExW")
	pDestroyWindow = user32.NewProc("DestroyWindow")
	staticClass, _ = syscall.UTF16PtrFromString("STATIC")
)

const hwndMessage = ^uintptr(2) // HWND_MESSAGE, (HWND)-3

// owner is a hidden message-only window to own the clipboard while ABA
// writes to it. Microsoft documents that opening the clipboard with no
// window makes EmptyClipboard leave it ownerless, after which
// SetClipboardData may fail. The window belongs to the calling OS thread,
// so callers lock the thread (clipboard calls are made from one thread).
var owner uintptr

func openClipboard() error {
	if owner == 0 {
		owner, _, _ = pCreateWindow.Call(0, uintptr(unsafe.Pointer(staticClass)), 0, 0, 0, 0, 0, 0, hwndMessage, 0, 0, 0)
	}
	for i := 0; i < 10; i++ {
		if r, _, _ := pOpenClipboard.Call(owner); r != 0 {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return errNoClipboard
}

// onClipboardThread runs fn on one locked OS thread, with the owner window
// created on (and destroyed with) that thread.
func onClipboardThread(fn func()) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer func() {
		if owner != 0 {
			pDestroyWindow.Call(owner)
			owner = 0
		}
	}()
	fn()
}

func globalBytes(b []byte) (uintptr, error) {
	h, _, err := pGlobalAlloc.Call(gmemMoveable, uintptr(len(b)))
	if h == 0 {
		return 0, err
	}
	p, _, err := pGlobalLock.Call(h)
	if p == 0 {
		pGlobalFree.Call(h)
		return 0, err
	}
	if len(b) > 0 {
		pMoveMemory.Call(p, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
	}
	pGlobalUnlock.Call(h)
	return h, nil
}

func setFormat(name string, data []byte) bool {
	n, _ := syscall.UTF16PtrFromString(name)
	f, _, _ := pRegisterFormat.Call(uintptr(unsafe.Pointer(n)))
	if f == 0 {
		return false
	}
	h, err := globalBytes(data)
	if err != nil {
		return false
	}
	if r, _, _ := pSetClipboard.Call(f, h); r == 0 {
		pGlobalFree.Call(h)
		return false
	}
	return true
}

func formatID(name string) uintptr {
	n, _ := syscall.UTF16PtrFromString(name)
	f, _, _ := pRegisterFormat.Call(uintptr(unsafe.Pointer(n)))
	return f
}

// exclusionFormats keep a copy out of clipboard history (Win+V), cloud
// clipboard sync and monitors that honour them (Microsoft documents all
// three; third-party clipboard managers may ignore them).
var exclusionFormats = []string{"ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"}

// Copy puts s on the clipboard, marked to be kept out of clipboard history,
// cloud sync and monitors, and returns the clipboard's change number (read
// after the clipboard is closed, so it's the number the copy ends with).
// Marks that couldn't be set are returned in missing: the caller must say
// so rather than claim the copy is excluded.
func Copy(s string) (seq uint32, missing []string, err error) {
	clipMu.Lock()
	defer clipMu.Unlock()
	onClipboardThread(func() { seq, missing, err = copyText(s) })
	return
}

func copyText(s string) (seq uint32, missing []string, err error) {
	if err := openClipboard(); err != nil {
		return 0, nil, err
	}
	closed := false
	closeIt := func() {
		if !closed {
			pCloseClipboard.Call()
			closed = true
		}
	}
	defer closeIt()
	pEmptyClipboard.Call()
	// The marks go first, so a monitor woken by the text sees them already.
	zero := []byte{0, 0, 0, 0}
	for _, f := range exclusionFormats {
		if !setFormat(f, zero) {
			missing = append(missing, f)
		}
	}
	u := utf16.Encode([]rune(s + "\x00"))
	b := unsafe.Slice((*byte)(unsafe.Pointer(&u[0])), len(u)*2)
	h, gerr := globalBytes(b)
	for i := range u {
		u[i] = 0
	}
	if gerr != nil {
		return 0, missing, gerr
	}
	if r, _, serr := pSetClipboard.Call(cfUnicodeText, h); r == 0 {
		pGlobalFree.Call(h)
		return 0, missing, serr
	}
	closeIt()
	n, _, _ := pSequenceNumber.Call()
	return uint32(n), missing, nil
}

// ClearIfUnchanged empties the clipboard if nothing was copied since seq.
// It reports whether it cleared (false: something newer is there, left alone).
func ClearIfUnchanged(seq uint32) (cleared bool, err error) {
	clipMu.Lock()
	defer clipMu.Unlock()
	onClipboardThread(func() { cleared, err = clearIfUnchanged(seq) })
	return
}

func clearIfUnchanged(seq uint32) (bool, error) {
	if now, _, _ := pSequenceNumber.Call(); uint32(now) != seq {
		return false, nil
	}
	if err := openClipboard(); err != nil {
		return false, err
	}
	defer pCloseClipboard.Call()
	// Check again with the clipboard held: nothing can be copied in between.
	if now, _, _ := pSequenceNumber.Call(); uint32(now) != seq {
		return false, nil
	}
	if r, _, err := pEmptyClipboard.Call(); r == 0 {
		return false, err
	}
	return true, nil
}

var pFormatAvailable = user32.NewProc("IsClipboardFormatAvailable")

// SelfTest copies a harmless test string, checks that every exclusion mark is
// on the clipboard alongside it, clears it, and checks that it's gone; and
// that a later copy by someone else is NOT cleared. It never touches a real
// password. Whatever the user had on the clipboard is replaced.
func SelfTest() []Check {
	var out []Check
	add := func(name string, ok bool, detail string) { out = append(out, Check{name, ok, detail}) }
	seq, missing, err := Copy("ABA clipboard self-test (not a password)")
	add("copy text", err == nil, errText(err))
	if err != nil {
		return out
	}
	for _, f := range exclusionFormats {
		ok := formatOnClipboard(formatID(f))
		bad := false
		for _, m := range missing {
			bad = bad || m == f
		}
		add("mark "+f, ok && !bad, "")
	}
	cleared, err := ClearIfUnchanged(seq)
	add("clear when unchanged", cleared && err == nil, errText(err))
	add("text gone after clearing", !formatOnClipboard(cfUnicodeText), "")
	seq2, _, err := Copy("ABA clipboard self-test 2")
	if err == nil {
		// Simulate the user copying something afterwards.
		seq3, _, _ := Copy("something you copied later")
		cleared, _ = ClearIfUnchanged(seq2)
		txt, _ := ReadText()
		add("leaves a newer copy alone", !cleared && txt == "something you copied later", "")
		ClearIfUnchanged(seq3)
	}
	return out
}

var clipMu sync.Mutex

var (
	pGetClipboard = user32.NewProc("GetClipboardData")
	pGlobalSize   = kernel32.NewProc("GlobalSize")
)

// ReadText reads the clipboard's text (for the self-test only).
func ReadText() (s string, err error) {
	clipMu.Lock()
	defer clipMu.Unlock()
	onClipboardThread(func() { s, err = readText() })
	return
}

// formatOnClipboard reports whether a format is on the clipboard now.
func formatOnClipboard(f uintptr) (ok bool) {
	clipMu.Lock()
	defer clipMu.Unlock()
	onClipboardThread(func() {
		if openClipboard() == nil {
			r, _, _ := pFormatAvailable.Call(f)
			ok = r != 0
			pCloseClipboard.Call()
		}
	})
	return
}

func readText() (string, error) {
	if err := openClipboard(); err != nil {
		return "", err
	}
	defer pCloseClipboard.Call()
	h, _, _ := pGetClipboard.Call(cfUnicodeText)
	if h == 0 {
		return "", nil
	}
	p, _, _ := pGlobalLock.Call(h)
	if p == 0 {
		return "", nil
	}
	defer pGlobalUnlock.Call(h)
	n, _, _ := pGlobalSize.Call(h)
	u := make([]uint16, n/2)
	if len(u) > 0 {
		pMoveMemory.Call(uintptr(unsafe.Pointer(&u[0])), p, uintptr(len(u)*2))
	}
	for i, c := range u {
		if c == 0 {
			u = u[:i]
			break
		}
	}
	return string(utf16.Decode(u)), nil
}
