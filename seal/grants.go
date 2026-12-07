package seal

import (
	"crypto/sha256"
	"encoding/binary"
	"sync"
	"time"

	"github.com/nimblescape/nimble/seal/internal/macos"
)

// Grants let nimble agent open a token again without asking: after one use confirmed with
// Touch ID (or a YubiKey), the agent keeps that token's key-wrapping key in memory for a
// slice of time, and every later use of the token extends the grant by another slice. A
// grant is per token (per recipient stanza: its ephemeral key is part of the request), so
// one confirmation never opens another token. Revoke ends every grant: Watch calls it when
// the screen locks or the Mac sleeps, so the next use asks for Touch ID again.
type Grants struct {
	// Slice is the length of a grant, asked anew for every grant (the agent reads it from
	// nimble.yaml, so a change takes effect without a restart). 0 or less: no grants.
	Slice func() time.Duration
	// now is time.Now; tests replace it.
	now func() time.Time

	mu sync.Mutex
	m  map[[32]byte]*grant
}

type grant struct {
	kek   []byte
	until time.Time
}

func (g *Grants) clock() time.Time {
	if g.now != nil {
		return g.now()
	}
	return time.Now()
}

func (g *Grants) slice() time.Duration {
	if g == nil || g.Slice == nil {
		return 0
	}
	return g.Slice()
}

// grantKey names one request: the recipient and the token's ephemeral key.
func grantKey(kind string, public, handle, eph []byte) [32]byte {
	h := sha256.New()
	for _, part := range [][]byte{[]byte(kind), public, handle, eph} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(part)))
		h.Write(n[:])
		h.Write(part)
	}
	var k [32]byte
	copy(k[:], h.Sum(nil))
	return k
}

// get returns a copy of the granted key-wrapping key for key and extends the grant by a
// slice, or nil when there is no grant (none, expired, or grants turned off).
func (g *Grants) get(key [32]byte) []byte {
	if g == nil {
		return nil
	}
	slice := g.slice()
	g.mu.Lock()
	defer g.mu.Unlock()
	e := g.m[key]
	if e == nil {
		return nil
	}
	now := g.clock()
	if slice <= 0 || !now.Before(e.until) {
		clear(e.kek)
		delete(g.m, key)
		return nil
	}
	e.until = now.Add(slice)
	return append([]byte(nil), e.kek...)
}

// put grants kek for key for one slice.
func (g *Grants) put(key [32]byte, kek []byte) {
	slice := g.slice()
	if slice <= 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.m == nil {
		g.m = map[[32]byte]*grant{}
	}
	if old := g.m[key]; old != nil {
		clear(old.kek)
	}
	g.m[key] = &grant{kek: append([]byte(nil), kek...), until: g.clock().Add(slice)}
}

// Revoke ends every grant and wipes the keys; it returns how many there were.
func (g *Grants) Revoke() int {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	n := len(g.m)
	for k, e := range g.m {
		clear(e.kek)
		delete(g.m, k)
	}
	return n
}

// Len is the number of grants held, expired ones included until their next use.
func (g *Grants) Len() int {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.m)
}

// sleepGap is how far the wall clock may run ahead of the monotonic clock between two
// checks before Watch takes it for a sleep: the monotonic clock stops while the machine
// sleeps (macOS, and Linux in suspend), the wall clock doesn't.
const sleepGap = 10 * time.Second

// Watch ends the grants when the screen locks or the machine sleeps or hibernates, until
// stop is closed. It checks every interval; log gets a line when it revokes grants.
func (g *Grants) Watch(stop <-chan struct{}, interval time.Duration, log func(string)) {
	t := time.NewTicker(interval)
	defer t.Stop()
	last := time.Now()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		now := time.Now()
		slept := now.Round(0).Sub(last.Round(0))-now.Sub(last) > sleepGap // wall minus monotonic
		last = now
		reason := ""
		if slept {
			reason = "the machine slept"
		} else if locked, known := macos.ScreenLocked(); known && locked {
			reason = "the screen locked" // while it stays locked, no grant lives either
		}
		if reason != "" {
			if n := g.Revoke(); n > 0 && log != nil {
				log("grants ended (" + reason + "): the next use of a token asks again")
			}
		}
	}
}
