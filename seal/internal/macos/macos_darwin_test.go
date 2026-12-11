//go:build darwin

package macos

import (
	"crypto/rand"
	"errors"
	"testing"
)

// The LAContext that carries the Touch ID dialog's reason is made, used in the key lookup
// and ended — for a key that isn't here, so no dialog shows.
func TestAuthContext(t *testing.T) {
	ctx, key := authContext("test the reason of nimble")
	if ctx == 0 || key == 0 {
		t.Skip("LocalAuthentication can't be reached here")
	}
	endContext(ctx)

	hash := make([]byte, 20)
	rand.Read(hash) // no key has it: the lookup finds nothing, Touch ID isn't asked
	if _, err := Sign(hash, []byte("data"), "log in to nowhere as nobody"); !errors.Is(err, ErrNoKey) {
		t.Fatalf("signing with a key that isn't here: %v", err)
	}
}
