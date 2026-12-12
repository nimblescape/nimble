//go:build !darwin

package macos

// ScreenLocked doesn't know: the lock screen is asked of macOS only.
func ScreenLocked() (locked, known bool) { return false, false }
