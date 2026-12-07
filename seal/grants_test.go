package seal

import (
	"bytes"
	"crypto/ecdh"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGrants(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	slice := 15 * time.Minute
	g := &Grants{Slice: func() time.Duration { return slice }, now: func() time.Time { return now }}
	k1, k2 := grantKey("enclave", []byte("pub"), []byte("h"), []byte("eph1")), grantKey("enclave", []byte("pub"), []byte("h"), []byte("eph2"))
	if k1 == k2 {
		t.Fatal("two tokens share a grant")
	}
	if g.get(k1) != nil {
		t.Fatal("a grant before any use")
	}
	g.put(k1, []byte("kek-1"))
	if got := g.get(k1); !bytes.Equal(got, []byte("kek-1")) || g.get(k2) != nil {
		t.Fatalf("grant: %q", got)
	}
	// every use extends it by a slice: 14 minutes, then 14 more, still granted
	now = now.Add(14 * time.Minute)
	if g.get(k1) == nil {
		t.Fatal("expired inside the slice")
	}
	now = now.Add(14 * time.Minute)
	if g.get(k1) == nil {
		t.Fatal("a use didn't extend the grant")
	}
	// a slice without a use: over
	now = now.Add(slice)
	if g.get(k1) != nil || g.Len() != 0 {
		t.Fatal("granted after a slice without a use")
	}
	// revoked: the screen locked, the Mac slept
	g.put(k1, []byte("kek-1"))
	g.put(k2, []byte("kek-2"))
	if n := g.Revoke(); n != 2 || g.get(k1) != nil || g.get(k2) != nil {
		t.Fatalf("revoke: %d", n)
	}
	// 0: every use asks
	slice = 0
	g.put(k1, []byte("kek-1"))
	if g.get(k1) != nil {
		t.Fatal("granted with tokenGrant 0")
	}
	// a nil Grants is no grants
	var none *Grants
	none.put(k1, []byte("x"))
	if none.get(k1) != nil || none.Revoke() != 0 {
		t.Fatal("nil grants")
	}
}

// Through the agent: the first opening of a token asks the key (Touch ID), the next ones
// within the grant don't; another token asks again; revoking asks again.
func TestAgentGrant(t *testing.T) {
	dir, err := os.MkdirTemp("", "seal")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	ka, a := newKey(t, "enclave/mac-a")
	soft := &softOpener{keys: map[string]*ecdh.PrivateKey{"enclave/mac-a": ka}}
	saved := localOpeners
	localOpeners = func() []opener { return []opener{soft} }
	defer func() { localOpeners = saved }()

	grants := &Grants{Slice: func() time.Duration { return 15 * time.Minute }}
	sock := filepath.Join(dir, "agent.sock")
	serve(t, sock, AgentOptions{Upstream: upstream(t, dir), Grants: grants})

	cherry, _ := Seal("cherry", nil, []byte("s3cret"), []Recipient{a})
	gh, _ := Seal("gh", nil, []byte("gho_x"), []Recipient{a})
	open := func(tok *Token) string {
		t.Helper()
		got, err := tok.open([]opener{&agentOpener{socket: sock}})
		if err != nil {
			t.Fatal(err)
		}
		return string(got)
	}
	if open(cherry) != "s3cret" || open(cherry) != "s3cret" || open(cherry) != "s3cret" {
		t.Fatal("wrong secret")
	}
	if soft.calls != 1 {
		t.Fatalf("three openings within the grant asked the key %d times, want 1", soft.calls)
	}
	if open(gh) != "gho_x" || soft.calls != 2 {
		t.Fatalf("another token: %d calls, want 2", soft.calls)
	}
	grants.Revoke()
	if open(cherry) != "s3cret" || soft.calls != 3 {
		t.Fatalf("after revoking: %d calls, want 3", soft.calls)
	}
}

// When the agent tried a key and failed (Touch ID cancelled), the same key isn't asked again
// locally: that would only show a second prompt.
func TestAgentRefusalNotRetried(t *testing.T) {
	dir, err := os.MkdirTemp("", "seal")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	ka, a := newKey(t, "enclave/mac-a")
	saved := localOpeners
	localOpeners = func() []opener { return []opener{refusing{&softOpener{keys: map[string]*ecdh.PrivateKey{"x": ka}}}} }
	defer func() { localOpeners = saved }()
	sock := filepath.Join(dir, "agent.sock")
	serve(t, sock, AgentOptions{Upstream: upstream(t, dir)})

	tok, _ := Seal("cherry", nil, []byte("s3cret"), []Recipient{a})
	local := &softOpener{keys: map[string]*ecdh.PrivateKey{"enclave/mac-a": ka}}
	_, err = tok.open([]opener{&agentOpener{socket: sock}, local})
	if err == nil || !errors.Is(err, ErrNoKey) || local.calls != 0 {
		t.Fatalf("after the agent's refusal: err %v, local asked %d times", err, local.calls)
	}
}

// The agent names who is asking, runs the key agreement through KEK (nimble: a process of
// its own), and shows Observe the requests it passes on.
func TestAgentHooks(t *testing.T) {
	dir, err := os.MkdirTemp("", "seal")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	ka, a := newKey(t, "enclave/mac-a")
	soft := &softOpener{keys: map[string]*ecdh.PrivateKey{"enclave/mac-a": ka}}
	saved := localOpeners
	localOpeners = func() []opener { return []opener{soft} } // the agent offers the key; KEK runs it
	defer func() { localOpeners = saved }()

	var log, observed, asked []string
	sock := filepath.Join(dir, "agent.sock")
	serve(t, sock, AgentOptions{Upstream: upstream(t, dir),
		Log:  func(s string) { log = append(log, s) },
		Peer: func(net.Conn) string { return "swan (ssh)" },
		KEK: func(r Recipient, eph []byte, prompt, who string) ([]byte, error) {
			asked = append(asked, who)
			return soft.kek(r, eph, prompt)
		},
		Observe: func(msg []byte, who string) { observed = append(observed, fmt.Sprintf("%d from %s", msg[0], who)) },
	})
	tok, _ := Seal("gh", nil, []byte("gho_x"), []Recipient{a})
	if got, err := tok.open([]opener{&agentOpener{socket: sock}}); err != nil || string(got) != "gho_x" {
		t.Fatalf("open: %q %v", got, err)
	}
	if len(asked) != 1 || asked[0] != "swan (ssh)" {
		t.Errorf("KEK asked by %v", asked)
	}
	if !strings.Contains(strings.Join(log, "\n"), "swan (ssh) asks to open nimble's sealed token gh") {
		t.Errorf("log: %v", log)
	}
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	writeMessage(c, []byte{13, 0, 0, 0, 0}) // a sign request: passed on, observed
	readMessage(c)
	if len(observed) != 1 || observed[0] != "13 from swan (ssh)" {
		t.Errorf("observed: %v", observed)
	}
}

// refusing has the key but fails the key agreement, as a cancelled Touch ID does.
type refusing struct{ *softOpener }

func (r refusing) kek(Recipient, []byte, string) ([]byte, error) {
	return nil, errors.New("Touch ID cancelled")
}
