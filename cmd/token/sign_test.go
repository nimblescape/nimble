package token

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nimblescape/nimble/seal"
)

// softKey stands in for a daily key: an sk-ecdsa key whose private half is in memory.
type softKey struct {
	priv *ecdsa.PrivateKey
	blob []byte // the sk-ecdsa public key blob, application "ssh:"
}

func newSoftKey(t *testing.T) softKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := priv.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	for _, s := range [][]byte{[]byte(seal.SKType), []byte("nistp256"), pub.Bytes(), []byte("ssh:")} {
		b.Write(sshString(s))
	}
	return softKey{priv: priv, blob: b.Bytes()}
}

func (k softKey) signer() signer {
	point, _, _ := seal.ParseSKKey(k.blob)
	return signer{
		has: func(p []byte) bool { return bytes.Equal(p, point) },
		sign: func(_, msg []byte, _ string) ([]byte, error) {
			h := sha256.Sum256(msg)
			return ecdsa.SignASN1(rand.Reader, k.priv, h[:])
		},
	}
}

// verifySK checks an sk-ecdsa signature as OpenSSH does (ssh-ecdsa-sk.c).
func verifySK(t *testing.T, k softKey, sig, data []byte) {
	t.Helper()
	rd := bytes.NewReader(sig)
	next := func() []byte {
		var n uint32
		if binary.Read(rd, binary.BigEndian, &n) != nil {
			t.Fatal("short signature")
		}
		b := make([]byte, n)
		if _, err := rd.Read(b); err != nil && n > 0 {
			t.Fatal(err)
		}
		return b
	}
	if typ := next(); string(typ) != seal.SKType {
		t.Fatalf("signature type %q", typ)
	}
	inner := bytes.NewReader(next())
	var rs [2]*big.Int
	for i := range rs {
		var n uint32
		binary.Read(inner, binary.BigEndian, &n)
		b := make([]byte, n)
		inner.Read(b)
		if len(b) > 0 && b[0]&0x80 != 0 {
			t.Fatal("mpint with the high bit set")
		}
		rs[i] = new(big.Int).SetBytes(b)
	}
	flags, _ := rd.ReadByte()
	var counter uint32
	binary.Read(rd, binary.BigEndian, &counter)
	if flags&0x01 == 0 {
		t.Error("no user-presence flag: sshd refuses it")
	}
	app, msg := sha256.Sum256([]byte("ssh:")), sha256.Sum256(data)
	var signed bytes.Buffer
	signed.Write(app[:])
	signed.WriteByte(flags)
	binary.Write(&signed, binary.BigEndian, counter)
	signed.Write(msg[:])
	h := sha256.Sum256(signed.Bytes())
	if !ecdsa.Verify(&k.priv.PublicKey, h[:], rs[0], rs[1]) {
		t.Fatal("the signature doesn't verify")
	}
}

// A sign request for a daily key is answered with a signature OpenSSH verifies; one for
// another key goes on to macOS's agent.
func TestSignFor(t *testing.T) {
	k := newSoftKey(t)
	data := []byte("data to sign")
	req := append(append([]byte{agentcSignRequest}, sshString(k.blob)...), append(sshString(data), 0, 0, 0, 0)...)
	var log []string
	answer := signFor(req, "ssh to swan in iTerm", func(s string) { log = append(log, s) }, k.signer())
	if len(answer) < 5 || answer[0] != agentSignResponse {
		t.Fatalf("answer %v, log %v", answer, log)
	}
	verifySK(t, k, answer[5:], data)
	if !strings.Contains(strings.Join(log, "\n"), "signed: confirm sudo for ssh to swan in iTerm") {
		t.Errorf("log: %v", log)
	}

	other := newSoftKey(t)
	req2 := append(append([]byte{agentcSignRequest}, sshString(other.blob)...), append(sshString(data), 0, 0, 0, 0)...)
	if a := signFor(req2, "ssh to swan", func(string) {}, k.signer()); a != nil {
		t.Error("a key that isn't this Mac's wasn't passed on")
	}
	if a := signFor([]byte{11}, "ssh to swan", func(string) {}, k.signer()); a != nil {
		t.Error("a request that isn't a signature wasn't passed on")
	}
}

func TestSignReason(t *testing.T) {
	login := append(append(sshString([]byte("sid")), 50), append(sshString([]byte("debian")), sshString([]byte("ssh-connection"))...)...)
	for _, tc := range []struct {
		data      []byte
		who, want string
	}{
		{login, "ssh to swan in iTerm", "log in as debian\nfor ssh to swan in iTerm"},
		{[]byte("pam_rssh challenge"), "ssh to swan for nimble update", "confirm sudo\nfor ssh to swan for nimble update"},
		{[]byte("x"), "git in iTerm", "sign\nfor git in iTerm"},
	} {
		if got := signReason(tc.data, tc.who); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.who, got, tc.want)
		}
	}
}

// End to end: a real sshd trusts the key as an sk-ecdsa key, and ssh logs in through an agent
// whose signatures come from signFor. Needs OpenSSH's sshd: NIMBLE_TEST_SSHD=1.
func TestSSHDAcceptsSignature(t *testing.T) {
	if os.Getenv("NIMBLE_TEST_SSHD") == "" {
		t.Skip("starts a local sshd: NIMBLE_TEST_SSHD=1")
	}
	sshd := "/opt/homebrew/sbin/sshd"
	if _, err := os.Stat(sshd); err != nil {
		if sshd, err = exec.LookPath("sshd"); err != nil {
			t.Skip("no sshd")
		}
	}
	dir, err := os.MkdirTemp("", "nsk") // short: unix socket paths are limited
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	k := newSoftKey(t)
	me, _ := user.Current()

	// sshd, as this user, trusting only the sk key
	hostKey := filepath.Join(dir, "host")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", hostKey).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %s", out)
	}
	auth := filepath.Join(dir, "authorized_keys")
	os.WriteFile(auth, []byte(seal.SKType+" "+base64.StdEncoding.EncodeToString(k.blob)+" nimble-test\n"), 0o600)
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	cfg := filepath.Join(dir, "sshd_config")
	os.WriteFile(cfg, []byte(fmt.Sprintf("Port %d\nListenAddress 127.0.0.1\nHostKey %s\nAuthorizedKeysFile %s\nPidFile %s\n"+
		"StrictModes no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nLogLevel VERBOSE\n",
		port, hostKey, auth, filepath.Join(dir, "sshd.pid"))), 0o600)
	var sshdLog bytes.Buffer
	d := exec.Command(sshd, "-D", "-e", "-f", cfg)
	d.Stderr = &sshdLog
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	defer d.Process.Kill()
	for i := 0; i < 50; i++ {
		if c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
			c.Close()
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	// the agent: identities from a stand-in upstream, signatures from signFor
	up := filepath.Join(dir, "up.sock")
	ul, err := net.Listen("unix", up)
	if err != nil {
		t.Fatal(err)
	}
	defer ul.Close()
	go func() {
		for {
			c, err := ul.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				for {
					var n uint32
					if binary.Read(c, binary.BigEndian, &n) != nil {
						return
					}
					msg := make([]byte, n)
					c.Read(msg)
					var answer []byte
					if msg[0] == 11 { // REQUEST_IDENTITIES: the sk key
						answer = append([]byte{12, 0, 0, 0, 1}, append(sshString(k.blob), sshString([]byte("nimble-test"))...)...)
					} else {
						answer = []byte{agentFailure}
					}
					binary.Write(c, binary.BigEndian, uint32(len(answer)))
					c.Write(answer)
				}
			}(c)
		}
	}()
	sock := filepath.Join(dir, "agent.sock")
	al, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer al.Close()
	var log []string
	go func() {
		for {
			c, err := al.Accept()
			if err != nil {
				return
			}
			go seal.ServeAgent(c, seal.AgentOptions{Upstream: up,
				Peer: func(net.Conn) string { return "ssh to 127.0.0.1" },
				Answer: func(msg []byte, who string) []byte {
					return signFor(msg, who, func(s string) { log = append(log, s) }, k.signer())
				},
			})
		}
	}()

	out, err := exec.Command("ssh", "-F", "/dev/null", "-o", "IdentityAgent="+sock, "-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "PasswordAuthentication=no",
		"-p", fmt.Sprint(port), me.Username+"@127.0.0.1", "echo logged-in").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "logged-in") {
		t.Fatalf("ssh: %v\n%s\nsshd:\n%s\nagent: %v", err, out, sshdLog.String(), log)
	}
	if !strings.Contains(sshdLog.String(), "Accepted publickey") || !strings.Contains(strings.Join(log, "\n"), "signed: log in as "+me.Username+" for ssh to 127.0.0.1") {
		t.Errorf("sshd:\n%s\nagent: %v", sshdLog.String(), log)
	}
}

// softPQ stands in for a post-quantum key of this Mac: an ssh-mldsa87-p384 key in memory.
type softPQ struct {
	pq  *mldsa.PrivateKey
	ec  *ecdsa.PrivateKey
	key seal.CompositeKey
}

func newSoftPQ(t *testing.T) softPQ {
	t.Helper()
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
	return softPQ{pq: pq, ec: ec, key: seal.CompositeKey{MLDSA: pq.PublicKey().Bytes(), P384: q}}
}

// signer signs as the enclave helper does, and records the Touch ID reason.
func (k softPQ) signer(reasons *[]string) signer {
	return signer{
		has:   func([]byte) bool { return false },
		hasPQ: func(blob []byte) bool { return bytes.Equal(blob, k.key.Blob()) },
		signPQ: func(_, data []byte, reason string) ([]byte, error) {
			*reasons = append(*reasons, reason)
			m := seal.CompositeMessage(data)
			pqSig, err := k.pq.Sign(nil, m, &mldsa.Options{Context: seal.CompositeLabel})
			if err != nil {
				return nil, err
			}
			h := sha512.Sum384(m)
			r, s, err := ecdsa.Sign(rand.Reader, k.ec, h[:])
			if err != nil {
				return nil, err
			}
			rs := make([]byte, 96)
			r.FillBytes(rs[:48])
			s.FillBytes(rs[48:])
			return seal.CompositeSignature(pqSig, rs)
		},
	}
}

// A sign request for a post-quantum key of this Mac is answered with its signature, the
// Touch ID dialog saying what for; one for another such key goes on to macOS's agent.
func TestSignForPQ(t *testing.T) {
	k := newSoftPQ(t)
	var reasons, log []string
	login := append(append(sshString([]byte("sid")), 50), append(sshString([]byte("debian")), sshString([]byte("ssh-connection"))...)...)
	req := append(append([]byte{agentcSignRequest}, sshString(k.key.Blob())...), append(sshString(login), 0, 0, 0, 0)...)
	answer := signFor(req, "ssh to swan in iTerm", func(s string) { log = append(log, s) }, k.signer(&reasons))
	if len(answer) < 5 || answer[0] != agentSignResponse || binary.BigEndian.Uint32(answer[1:]) != uint32(len(answer)-5) {
		t.Fatalf("answer %x, log %v", answer, log)
	}
	if err := k.key.Verify(login, answer[5:]); err != nil {
		t.Fatal(err)
	}
	if len(reasons) != 1 || reasons[0] != "log in as debian\nfor ssh to swan in iTerm" {
		t.Errorf("reasons %q", reasons)
	}
	if !strings.Contains(strings.Join(log, "\n"), "signed: log in as debian for ssh to swan in iTerm") {
		t.Errorf("log: %v", log)
	}

	other := newSoftPQ(t)
	req2 := append(append([]byte{agentcSignRequest}, sshString(other.key.Blob())...), append(sshString(login), 0, 0, 0, 0)...)
	if a := signFor(req2, "ssh to swan", func(string) {}, k.signer(&reasons)); a != nil {
		t.Error("a post-quantum key that isn't this Mac's wasn't passed on")
	}

	failing := k.signer(&reasons)
	failing.signPQ = func([]byte, []byte, string) ([]byte, error) { return nil, fmt.Errorf("Touch ID cancelled") }
	if a := signFor(req, "ssh to swan", func(string) {}, failing); len(a) != 1 || a[0] != agentFailure {
		t.Errorf("a cancelled Touch ID answered %x", a)
	}
}
