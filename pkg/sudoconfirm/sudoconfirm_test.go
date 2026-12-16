package sudoconfirm

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/nimblescape/nimble/seal"
	"github.com/nimblescape/nimble/seal/sshkey"
)

// testKey is a key with its private part: the agent side of the tests.
type testKey struct {
	key  Key
	sign func(data []byte) []byte
}

func newEd25519(t *testing.T) testKey {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blob := sshkey.AppendString(sshkey.AppendString(nil, []byte(typeEd25519)), pub)
	return testKey{Key{typeEd25519, blob}, func(data []byte) []byte {
		return sshkey.AppendString(sshkey.AppendString(nil, []byte(typeEd25519)), ed25519.Sign(priv, data))
	}}
}

// newSKEd25519 simulates an Ed25519 key on a FIDO2 security key that signs with the flags.
func newSKEd25519(t *testing.T, flags byte) testKey {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	app := []byte("ssh:")
	blob := sshkey.AppendString(sshkey.AppendString(sshkey.AppendString(nil, []byte(typeSKEd25519)), pub), app)
	return testKey{Key{typeSKEd25519, blob}, func(data []byte) []byte {
		appHash, dataHash := sha256.Sum256(app), sha256.Sum256(data)
		msg := append(appHash[:], flags)
		msg = binary.BigEndian.AppendUint32(msg, 7)
		msg = append(msg, dataHash[:]...)
		sig := sshkey.AppendString(sshkey.AppendString(nil, []byte(typeSKEd25519)), ed25519.Sign(priv, msg))
		return binary.BigEndian.AppendUint32(append(sig, flags), 7)
	}}
}

func newMLDSA44Ed25519(t *testing.T) testKey {
	priv, err := seal.NewMLDSA44Ed25519()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := seal.MLDSA44Ed25519Public(priv)
	if err != nil {
		t.Fatal(err)
	}
	return testKey{Key{typeMLDSA44Ed25519, pub.Blob()}, func(data []byte) []byte {
		sig, err := seal.SignMLDSA44Ed25519(priv, pub, data)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}}
}

func newMLDSA87P384(t *testing.T) testKey {
	pq, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	q, err := ec.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	pub := sshkey.CompositeKey{MLDSA: pq.PublicKey().Bytes(), P384: q}
	return testKey{Key{typeMLDSA87P384, pub.Blob()}, func(data []byte) []byte {
		m := sshkey.CompositeMessage(data)
		pqSig, err := pq.Sign(nil, m, &mldsa.Options{Context: sshkey.CompositeLabel})
		if err != nil {
			t.Fatal(err)
		}
		h := sha512.Sum384(m)
		r, s, err := ecdsa.Sign(rand.Reader, ec, h[:])
		if err != nil {
			t.Fatal(err)
		}
		rs := make([]byte, 96)
		r.FillBytes(rs[:48])
		s.FillBytes(rs[48:])
		sig, err := sshkey.CompositeSignature(pqSig, rs)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}}
}

// fakeAgent serves the agent protocol on a Unix socket with keys, in their order.
type fakeAgent struct {
	keys    []testKey
	answer  func(req []byte) []byte // replaces the normal answer when it returns non-nil
	signed  atomic.Int32
	lastReq atomic.Value // []byte: the data of the last sign request
}

func (a *fakeAgent) serve(t *testing.T) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "agent.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go a.handle(c)
		}
	}()
	return sock
}

func (a *fakeAgent) handle(c net.Conn) {
	defer c.Close()
	for {
		var head [4]byte
		if _, err := io.ReadFull(c, head[:]); err != nil {
			return
		}
		req := make([]byte, binary.BigEndian.Uint32(head[:]))
		if _, err := io.ReadFull(c, req); err != nil {
			return
		}
		ans := a.reply(req)
		if _, err := c.Write(sshkey.AppendString(nil, ans)); err != nil {
			return
		}
	}
}

func (a *fakeAgent) reply(req []byte) []byte {
	if a.answer != nil {
		if ans := a.answer(req); ans != nil {
			return ans
		}
	}
	switch req[0] {
	case agentRequestIdentites:
		ans := binary.BigEndian.AppendUint32([]byte{agentIdentitiesAnswer}, uint32(len(a.keys)))
		for _, k := range a.keys {
			ans = sshkey.AppendString(sshkey.AppendString(ans, k.key.Blob), []byte("comment"))
		}
		return ans
	case agentSignRequest:
		r := sshkey.NewReader(req[1:])
		blob, data := r.String(), r.String()
		a.lastReq.Store(bytes.Clone(data))
		for _, k := range a.keys {
			if bytes.Equal(k.key.Blob, blob) {
				a.signed.Add(1)
				return sshkey.AppendString([]byte{agentSignResponse}, k.sign(data))
			}
		}
	}
	return []byte{agentFailure}
}

func dial(t *testing.T, sock string) net.Conn {
	t.Helper()
	c, err := dialAgent(sock, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestConfirmEachType(t *testing.T) {
	for _, k := range []testKey{newMLDSA87P384(t), newMLDSA44Ed25519(t), newEd25519(t), newSKEd25519(t, flagUserPresent)} {
		t.Run(k.key.Type, func(t *testing.T) {
			other := newEd25519(t)
			a := &fakeAgent{keys: []testKey{other, k}}
			got, err := Confirm(dial(t, a.serve(t)), []Key{k.key}, "swan", "debian")
			if err != nil {
				t.Fatal(err)
			}
			if got.Type != k.key.Type || a.signed.Load() != 1 {
				t.Fatalf("confirmed with %s after %d signatures", got.Type, a.signed.Load())
			}
		})
	}
}

func TestConfirmSignsOnceWithTheAgentsFirstKey(t *testing.T) {
	first, second := newMLDSA87P384(t), newEd25519(t)
	a := &fakeAgent{keys: []testKey{first, second}}
	got, err := Confirm(dial(t, a.serve(t)), []Key{second.key, first.key}, "swan", "debian")
	if err != nil {
		t.Fatal(err)
	}
	if got.Type != typeMLDSA87P384 || a.signed.Load() != 1 {
		t.Fatalf("confirmed with %s after %d signatures, want %s after 1", got.Type, a.signed.Load(), typeMLDSA87P384)
	}
}

func TestConfirmRefuses(t *testing.T) {
	ed := newEd25519(t)
	tests := []struct {
		name     string
		agent    *fakeAgent
		keys     []Key
		want     string
		expected bool
	}{
		{"no sudo key in the agent", &fakeAgent{keys: []testKey{newEd25519(t)}}, []Key{ed.key}, "none of the 1 sudo keys", true},
		{"the agent declines", &fakeAgent{keys: []testKey{ed}, answer: func(req []byte) []byte {
			if req[0] == agentSignRequest {
				return []byte{agentFailure}
			}
			return nil
		}}, []Key{ed.key}, "did not sign", true},
		{"a signature of other data", &fakeAgent{keys: []testKey{{ed.key, func([]byte) []byte { return ed.sign([]byte("other")) }}}}, []Key{ed.key}, "does not verify", false},
		{"a security key without a touch", func() *fakeAgent {
			sk := newSKEd25519(t, 0)
			return &fakeAgent{keys: []testKey{sk}}
		}(), nil, "without a touch", false},
		{"a message larger than the limit", &fakeAgent{answer: func([]byte) []byte { return make([]byte, maxMessage+1) }}, []Key{ed.key}, "message of", false},
		{"too many keys", &fakeAgent{answer: func(req []byte) []byte {
			return binary.BigEndian.AppendUint32([]byte{agentIdentitiesAnswer}, maxIdentities+1)
		}}, []Key{ed.key}, "at most", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			keys := tt.keys
			if keys == nil {
				keys = []Key{tt.agent.keys[0].key}
			}
			_, err := Confirm(dial(t, tt.agent.serve(t)), keys, "swan", "debian")
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v, want an error with %q", err, tt.want)
			}
			if got := errors.As(err, new(expected)); got != tt.expected {
				t.Fatalf("expected = %v, want %v (%v)", got, tt.expected, err)
			}
		})
	}
}

func TestSignedData(t *testing.T) {
	ed := newEd25519(t)
	a := &fakeAgent{keys: []testKey{ed}}
	if _, err := Confirm(dial(t, a.serve(t)), []Key{ed.key}, "swan", "debian"); err != nil {
		t.Fatal(err)
	}
	data := a.lastReq.Load().([]byte)
	r := sshkey.NewReader(data[6:])
	ns, reserved, alg, hash := r.String(), r.String(), r.String(), r.String()
	if string(data[:6]) != "SSHSIG" || !r.Done() || string(ns) != Namespace || len(reserved) != 0 || string(alg) != "sha512" || len(hash) != 64 {
		t.Fatalf("signed data %q", data)
	}
	if bytes.Equal(SignedData(make([]byte, 32), "swan", "debian"), SignedData(make([]byte, 32), "swan", "claude")) {
		t.Fatal("the user is not part of the signed data")
	}
	if !IsSignedData(data) {
		t.Fatal("IsSignedData refuses the signed data")
	}
	other := append([]byte(nil), data...)
	other[len(other)-1] ^= 1 // still the form: a different hash
	for _, d := range [][]byte{
		nil,
		[]byte("data to sign"),
		data[:len(data)-1], // short
		append(other, 0),   // trailing byte
		bytes.Replace(data, []byte(Namespace), []byte("sudo@nimblescape.org"), 1), // other namespace
		bytes.Replace(data, []byte("sha512"), []byte("sha256"), 1),                // other hash name
	} {
		if IsSignedData(d) {
			t.Errorf("IsSignedData(%q) = true", d)
		}
	}
	if !IsSignedData(other) {
		t.Error("IsSignedData depends on the hash value")
	}
}

func TestParseKeys(t *testing.T) {
	ed, mldsa87 := newEd25519(t), newMLDSA87P384(t)
	line := func(k Key) string { return k.Type + " " + base64.StdEncoding.EncodeToString(k.Blob) }
	content := strings.Join([]string{
		"# nimble",
		"",
		line(mldsa87.key) + " hannes-macbook-pro",
		line(ed.key),
		`from="10.0.0.1" ` + line(ed.key), // options
		"ssh-rsa " + base64.StdEncoding.EncodeToString(ed.key.Blob),             // another type
		typeEd25519 + " " + base64.StdEncoding.EncodeToString(mldsa87.key.Blob), // blob of another type
		"ecdsa-sha2-nistp256 AAAA",                                              // P-256 alone
		typeEd25519 + " not-base64",                                             // no key
	}, "\n")
	keys, bad := ParseKeys([]byte(content))
	if len(keys) != 2 || keys[0].Type != typeMLDSA87P384 || keys[1].Type != typeEd25519 || bad != 5 {
		t.Fatalf("%d keys, %d bad lines", len(keys), bad)
	}
}

func TestReadKeys(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the key file must belong to root")
	}
	ed := newEd25519(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "debian.keys")
	if err := os.WriteFile(file, []byte(typeEd25519+" "+base64.StdEncoding.EncodeToString(ed.key.Blob)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if keys, err := ReadKeys(file); err != nil || len(keys) != 1 {
		t.Fatalf("%d keys, %v", len(keys), err)
	}
	if err := os.Chmod(file, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadKeys(file); err == nil || !strings.Contains(err.Error(), "others can write") {
		t.Fatalf("a file others can write: %v", err)
	}
	link := filepath.Join(dir, "claude.keys")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadKeys(link); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("a symbolic link: %v", err)
	}
}

func TestPAMUser(t *testing.T) {
	ok := []string{"PAM_TYPE=auth", "PAM_SERVICE=sudo", "PAM_USER=debian"}
	if u, err := PAMUser(ok); err != nil || u != "debian" {
		t.Fatalf("%q, %v", u, err)
	}
	if u, err := PAMUser([]string{"PAM_TYPE=auth", "PAM_SERVICE=sudo-i", "PAM_USER=debian"}); err != nil || u != "debian" {
		t.Fatalf("sudo-i: %q, %v", u, err)
	}
	for name, env := range map[string][]string{
		"no PAM_TYPE":         {"PAM_SERVICE=sudo", "PAM_USER=debian"},
		"account, not auth":   {"PAM_TYPE=account", "PAM_SERVICE=sudo", "PAM_USER=debian"},
		"su":                  {"PAM_TYPE=auth", "PAM_SERVICE=su", "PAM_USER=debian"},
		"two users":           {"PAM_TYPE=auth", "PAM_SERVICE=sudo", "PAM_USER=root", "PAM_USER=debian"},
		"a path in the name":  {"PAM_TYPE=auth", "PAM_SERVICE=sudo", "PAM_USER=../debian"},
		"an empty name":       {"PAM_TYPE=auth", "PAM_SERVICE=sudo", "PAM_USER="},
		"a name with a space": {"PAM_TYPE=auth", "PAM_SERVICE=sudo", "PAM_USER=de bian"},
	} {
		if u, err := PAMUser(env); err == nil {
			t.Errorf("%s: accepted %q", name, u)
		}
	}
}

func TestRealUID(t *testing.T) {
	status := []byte("Name:\tsudo\nPPid:\t306\nUid:\t1000\t0\t0\t0\nGid:\t1000\t0\t0\t0\n")
	if uid, ok := RealUID(status); !ok || uid != 1000 {
		t.Fatalf("%d, %v", uid, ok)
	}
	if _, ok := RealUID([]byte("Name:\tsudo\n")); ok {
		t.Fatal("no Uid line")
	}
}

func TestAgentSocket(t *testing.T) {
	env := []byte("HOME=/home/debian\x00SSH_AUTH_SOCK=/tmp/ssh-x/agent.1\x00SSH_AUTH_SOCK=/tmp/other\x00")
	if s, err := AgentSocket(env); err != nil || s != "/tmp/ssh-x/agent.1" {
		t.Fatalf("%q, %v", s, err)
	}
	if _, err := AgentSocket([]byte("HOME=/home/debian\x00")); !errors.As(err, new(expected)) {
		t.Fatalf("no socket: %v", err)
	}
	for _, s := range []string{"agent.1", "/tmp/../tmp/agent", "/" + strings.Repeat("a", 120), "localhost:22"} {
		if _, err := AgentSocket([]byte("SSH_AUTH_SOCK=" + s)); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}

func TestDialAgentChecksTheOwner(t *testing.T) {
	sock := (&fakeAgent{}).serve(t)
	c, err := dialAgent(sock, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if os.Getuid() == 0 {
		t.Skip("an agent of root is accepted for every user")
	}
	if _, err := dialAgent(sock, os.Getuid()+1); err == nil || !strings.Contains(err.Error(), "runs as user ID") {
		t.Fatalf("the agent of another user: %v", err)
	}
}
