//go:build darwin

package macos

import "testing"

// The lock screen check reaches CoreFoundation; whether it knows depends on the session.
func TestScreenLocked(t *testing.T) {
	if err := load(); err != nil {
		t.Fatal(err)
	}
	locked, known := ScreenLocked()
	t.Logf("locked %v, known %v", locked, known)
}
