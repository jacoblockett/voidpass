//go:build windows

package clipboard

import (
	"fmt"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

const (
	cfUnicodeText = 13
	gmemMoveable  = 0x0002
)

var (
	user32           = syscall.NewLazyDLL("user32.dll")
	kernel32         = syscall.NewLazyDLL("kernel32.dll")
	openClipboard    = user32.NewProc("OpenClipboard")
	closeClipboard   = user32.NewProc("CloseClipboard")
	emptyClipboard   = user32.NewProc("EmptyClipboard")
	setClipboardData = user32.NewProc("SetClipboardData")
	globalAlloc      = kernel32.NewProc("GlobalAlloc")
	globalLock       = kernel32.NewProc("GlobalLock")
	globalUnlock     = kernel32.NewProc("GlobalUnlock")
	globalFree       = kernel32.NewProc("GlobalFree")
)

// Write copies text to the Windows clipboard using CF_UNICODETEXT.
func Write(text string) error {
	utf16Data := utf16.Encode([]rune(text + "\x00"))
	byteLen := uintptr(len(utf16Data) * 2)

	r, _, err := openClipboard.Call(0)
	if r == 0 {
		return fmt.Errorf("open clipboard: %w", err)
	}
	defer closeClipboard.Call()

	r, _, err = emptyClipboard.Call()
	if r == 0 {
		return fmt.Errorf("empty clipboard: %w", err)
	}

	hMem, _, err := globalAlloc.Call(gmemMoveable, byteLen)
	if hMem == 0 {
		return fmt.Errorf("global alloc: %w", err)
	}

	ptr, _, err := globalLock.Call(hMem)
	if ptr == 0 {
		globalFree.Call(hMem)
		return fmt.Errorf("global lock: %w", err)
	}

	dst := unsafe.Slice((*uint16)(unsafe.Pointer(ptr)), len(utf16Data))
	copy(dst, utf16Data)
	globalUnlock.Call(hMem)

	r, _, err = setClipboardData.Call(cfUnicodeText, hMem)
	if r == 0 {
		globalFree.Call(hMem)
		return fmt.Errorf("set clipboard data: %w", err)
	}
	return nil
}
