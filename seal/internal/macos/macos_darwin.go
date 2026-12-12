//go:build darwin

// Package macos calls the CoreFoundation and CoreGraphics frameworks of macOS without cgo,
// so that nimble keeps building with CGO_ENABLED=0. It imports two functions from libSystem,
// dlopen and dlsym, and calls them through the libc call path of the Go runtime, as
// golang.org/x/sys/unix does. Every other function and constant it finds with dlsym and
// calls by its address on the same path.
//
// It does one job: it tells whether the screen of the login session is locked, so that the
// grants of nimble agent end on the lock screen.
package macos

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"unsafe"
)

//go:cgo_import_dynamic macos_dlopen dlopen "/usr/lib/libSystem.B.dylib"
//go:cgo_import_dynamic macos_dlsym dlsym "/usr/lib/libSystem.B.dylib"

// The addresses of the trampolines in the assembly file.
var dlopenABI0, dlsymABI0 uintptr

// syscall6 is the libc call path of the runtime: it switches to the system stack, calls fn
// with the C calling convention and tells the scheduler that the goroutine is blocked.
//
//go:linkname syscall6 syscall.syscall6
func syscall6(fn, a1, a2, a3, a4, a5, a6 uintptr) (r1, r2, err uintptr)

// call calls the C function at fn with up to six integer or pointer arguments. Extra
// arguments are zero, which C ignores.
func call(fn uintptr, args ...uintptr) uintptr {
	var a [6]uintptr
	copy(a[:], args)
	r, _, _ := syscall6(fn, a[0], a[1], a[2], a[3], a[4], a[5])
	return r
}

const rtldNow = 0x2

var (
	loadOnce sync.Once
	loadErr  error
	fn       struct {
		CFRelease, CFStringCreateWithBytes, CFDictionaryGetValue uintptr
	}
	cfBooleanTrue uintptr // the value of kCFBooleanTrue
)

// cstring is a NUL-terminated copy of s, kept alive by the caller.
func cstring(s string) []byte { return append([]byte(s), 0) }

func dlopen(path string) uintptr {
	p := cstring(path)
	h := call(dlopenABI0, uintptr(unsafe.Pointer(&p[0])), rtldNow)
	runtime.KeepAlive(p)
	return h
}

func dlsym(lib uintptr, name string) uintptr {
	p := cstring(name)
	a := call(dlsymABI0, lib, uintptr(unsafe.Pointer(&p[0])))
	runtime.KeepAlive(p)
	return a
}

// ptr turns an address from C into a pointer without a uintptr conversion that go vet
// rejects: the address is C memory, which the Go collector neither moves nor frees.
func ptr(addr uintptr) unsafe.Pointer { return *(*unsafe.Pointer)(unsafe.Pointer(&addr)) }

// load finds the functions and constants of CoreFoundation once.
func load() error {
	loadOnce.Do(func() {
		cf := dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
		if cf == 0 {
			loadErr = errors.New("the CoreFoundation framework of macOS can't be loaded")
			return
		}
		var missing []string
		for name, p := range map[string]*uintptr{
			"CFRelease": &fn.CFRelease, "CFStringCreateWithBytes": &fn.CFStringCreateWithBytes,
			"CFDictionaryGetValue": &fn.CFDictionaryGetValue,
		} {
			if *p = dlsym(cf, name); *p == 0 {
				missing = append(missing, name)
			}
		}
		if a := dlsym(cf, "kCFBooleanTrue"); a != 0 {
			cfBooleanTrue = *(*uintptr)(ptr(a))
		}
		if cfBooleanTrue == 0 {
			missing = append(missing, "kCFBooleanTrue")
		}
		if len(missing) > 0 {
			loadErr = fmt.Errorf("the CoreFoundation framework of this macOS lacks %v", missing)
		}
	})
	return loadErr
}

// CoreFoundation helpers. A function named Create or Copy returns an object the caller
// releases.

const utf8Encoding = 0x08000100 // kCFStringEncodingUTF8

func release(obj uintptr) {
	if obj != 0 {
		call(fn.CFRelease, obj)
	}
}

func cfString(s string) uintptr {
	b := []byte(s)
	if len(b) == 0 {
		b = []byte{0}
	}
	r := call(fn.CFStringCreateWithBytes, 0, uintptr(unsafe.Pointer(&b[0])), uintptr(len(s)), utf8Encoding, 0)
	runtime.KeepAlive(b)
	return r
}

var (
	sessionOnce    sync.Once
	sessionCurrent uintptr // CGSessionCopyCurrentDictionary of CoreGraphics
)

// ScreenLocked reports whether the screen of this user's login session is locked. known is
// false where macOS doesn't tell: no login window session (ssh only) or no CoreGraphics.
func ScreenLocked() (locked, known bool) {
	if load() != nil {
		return false, false
	}
	sessionOnce.Do(func() {
		if cg := dlopen("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics"); cg != 0 {
			sessionCurrent = dlsym(cg, "CGSessionCopyCurrentDictionary")
		}
	})
	if sessionCurrent == 0 {
		return false, false
	}
	d := call(sessionCurrent)
	if d == 0 {
		return false, false
	}
	defer release(d)
	key := cfString("CGSSessionScreenIsLocked") // present, and true, while the screen is locked
	defer release(key)
	return call(fn.CFDictionaryGetValue, d, key) == cfBooleanTrue, true
}
