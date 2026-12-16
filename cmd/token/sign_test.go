package token

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nimblescape/nimble/pkg/keys"
	"github.com/nimblescape/nimble/pkg/sudoconfirm"
	"github.com/nimblescape/nimble/seal"
	"github.com/nimblescape/nimble/seal/sshkey"
)

// softKey stands in for a daily key: an Ed25519 key in memory, where the enclave helper
// would open the sealed one.
type softKey struct {
	priv ed25519.PrivateKey
	blob []byte // the ssh-ed25519 public key blob
}

func newSoftKey(t *testing.T) softKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return softKey{priv: priv, blob: seal.Ed25519Blob(pub)}
}

// signer signs as helperSign does for a daily key, and records the Touch ID reason.
func (k softKey) signer(reasons *[]string) signer {
	return signer{
		has: func(blob []byte) bool { return bytes.Equal(blob, k.blob) },
		sign: func(_, data []byte, reason string) ([]byte, error) {
			*reasons = append(*reasons, reason)
			return seal.Ed25519Signature(ed25519.Sign(k.priv, data)), nil
		},
	}
}

// verifyEd25519 checks an ssh-ed25519 signature as OpenSSH does (ssh-ed25519.c).
func verifyEd25519(t *testing.T, k softKey, sig, data []byte) {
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
	if typ := next(); string(typ) != seal.Ed25519Type {
		t.Fatalf("signature type %q", typ)
	}
	s := next()
	if rd.Len() != 0 || len(s) != ed25519.SignatureSize {
		t.Fatalf("signature of %d bytes, %d left over", len(s), rd.Len())
	}
	if !ed25519.Verify(k.priv.Public().(ed25519.PublicKey), data, s) {
		t.Fatal("the signature doesn't verify")
	}
}

// A sign request for a daily key is answered with a signature OpenSSH verifies, the Touch
// ID dialog saying what for; one for another key goes on to macOS's agent.
func TestSignFor(t *testing.T) {
	k := newSoftKey(t)
	data := sudoconfirm.SignedData(make([]byte, 32), "swan", "debian")
	req := append(append([]byte{agentcSignRequest}, sshString(k.blob)...), append(sshString(data), 0, 0, 0, 0)...)
	var log, reasons []string
	answer := signFor(req, "ssh to swan in iTerm", func(s string) { log = append(log, s) }, k.signer(&reasons))
	if len(answer) < 5 || answer[0] != agentSignResponse || binary.BigEndian.Uint32(answer[1:]) != uint32(len(answer)-5) {
		t.Fatalf("answer %v, log %v", answer, log)
	}
	verifyEd25519(t, k, answer[5:], data)
	if !strings.Contains(strings.Join(log, "\n"), "signed: confirm sudo for ssh to swan in iTerm") {
		t.Errorf("log: %v", log)
	}
	if len(reasons) != 1 || reasons[0] != "confirm sudo\nfor ssh to swan in iTerm" {
		t.Errorf("reasons %q", reasons)
	}

	other := newSoftKey(t)
	req2 := append(append([]byte{agentcSignRequest}, sshString(other.blob)...), append(sshString(data), 0, 0, 0, 0)...)
	if a := signFor(req2, "ssh to swan", func(string) {}, k.signer(&reasons)); a != nil {
		t.Error("a key that isn't this Mac's wasn't passed on")
	}
	if a := signFor([]byte{11}, "ssh to swan", func(string) {}, k.signer(&reasons)); a != nil {
		t.Error("a request that isn't a signature wasn't passed on")
	}
	failing := k.signer(&reasons)
	failing.sign = func([]byte, []byte, string) ([]byte, error) { return nil, fmt.Errorf("Touch ID cancelled") }
	if a := signFor(req, "ssh to swan", func(string) {}, failing); len(a) != 1 || a[0] != agentFailure {
		t.Errorf("a cancelled Touch ID answered %x", a)
	}
}

func TestSignReason(t *testing.T) {
	login := append(append(sshString([]byte("sid")), 50), append(sshString([]byte("debian")), sshString([]byte("ssh-connection"))...)...)
	for _, tc := range []struct {
		data      []byte
		who, want string
	}{
		{login, "ssh to swan in iTerm", "log in as debian\nfor ssh to swan in iTerm"},
		{sudoconfirm.SignedData(make([]byte, 32), "swan", "debian"), "ssh to swan for nimble update", "confirm sudo\nfor ssh to swan for nimble update"},
		{[]byte("challenge"), "ssh to swan", "sign\nfor ssh to swan"},
		{[]byte("x"), "git in iTerm", "sign\nfor git in iTerm"},
	} {
		if got := signReason(tc.data, tc.who); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.who, got, tc.want)
		}
	}
}

// End to end: a real sshd trusts the daily key, and ssh logs in through an agent
// whose signatures come from signFor. Needs OpenSSH's sshd: NIMBLE_TEST_SSHD=1.
func TestSSHDAcceptsSignature(t *testing.T) {
	k := newSoftKey(t)
	sshdLogin(t, seal.Ed25519Type, "ed25519", k.blob, k.signer(new([]string)))
}

// The level below ssh-mldsa87-p384: an sshd that takes only ssh-mldsa44-ed25519 (OpenSSH 10.6)
// accepts the agent's signature of such a key, made as for a Mac's or a YubiKey's key.
func TestSSHDAcceptsMLDSA44Ed25519(t *testing.T) {
	key, err := seal.NewMLDSA44Ed25519()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := seal.MLDSA44Ed25519Public(key)
	if err != nil {
		t.Fatal(err)
	}
	s := signer{
		has: func(blob []byte) bool { return bytes.Equal(blob, pub.Blob()) },
		sign: func(_, data []byte, _ string) ([]byte, error) {
			return seal.SignMLDSA44Ed25519(key, pub, data)
		},
	}
	sshdLogin(t, sshkey.MLDSA44Ed25519Type, "mldsa44-ed25519", pub.Blob(), s)
}

// sshdLogin logs in to a local sshd that takes only keys of type typ (host key type hostType
// of ssh-keygen -t), with the key blob in an agent whose signatures come from signFor with s.
// It starts the sshd only when NIMBLE_TEST_SSHD is set, and the local OpenSSH has the type.
func sshdLogin(t *testing.T, typ, hostType string, blob []byte, s signer) {
	if os.Getenv("NIMBLE_TEST_SSHD") == "" {
		t.Skip("starts a local sshd: NIMBLE_TEST_SSHD=1")
	}
	sshd := "/opt/homebrew/sbin/sshd"
	if _, err := os.Stat(sshd); err != nil {
		if sshd, err = exec.LookPath("sshd"); err != nil {
			t.Skip("no sshd")
		}
	}
	if out, _ := exec.Command("ssh", "-Q", "PubkeyAcceptedAlgorithms").Output(); !slices.Contains(strings.Fields(string(out)), typ) {
		t.Skip("this OpenSSH has no " + typ)
	}
	dir, err := os.MkdirTemp("", "nd") // short: unix socket paths are limited
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	me, _ := user.Current()

	// sshd, as this user, trusting only the key, and only keys of its type
	hostKey := filepath.Join(dir, "host")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", hostType, "-N", "", "-f", hostKey).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %s", out)
	}
	auth := filepath.Join(dir, "authorized_keys")
	os.WriteFile(auth, []byte(typ+" "+base64.StdEncoding.EncodeToString(blob)+" nimble-test\n"), 0o600)
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	cfg := filepath.Join(dir, "sshd_config")
	os.WriteFile(cfg, []byte(fmt.Sprintf("Port %d\nListenAddress 127.0.0.1\nHostKey %s\nAuthorizedKeysFile %s\nPidFile %s\n"+
		"StrictModes no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nLogLevel VERBOSE\n"+
		"PubkeyAcceptedAlgorithms %s\n",
		port, hostKey, auth, filepath.Join(dir, "sshd.pid"), typ)), 0o600)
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
					if msg[0] == 11 { // REQUEST_IDENTITIES: the key
						answer = append([]byte{12, 0, 0, 0, 1}, append(sshString(blob), sshString([]byte("nimble-test"))...)...)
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
					return signFor(msg, who, func(line string) { log = append(log, line) }, s)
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
	key sshkey.CompositeKey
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
	return softPQ{pq: pq, ec: ec, key: sshkey.CompositeKey{MLDSA: pq.PublicKey().Bytes(), P384: q}}
}

// signer signs as the enclave helper does, and records the Touch ID reason.
func (k softPQ) signer(reasons *[]string) signer {
	return signer{
		has: func(blob []byte) bool { return bytes.Equal(blob, k.key.Blob()) },
		sign: func(_, data []byte, reason string) ([]byte, error) {
			*reasons = append(*reasons, reason)
			m := sshkey.CompositeMessage(data)
			pqSig, err := k.pq.Sign(nil, m, &mldsa.Options{Context: sshkey.CompositeLabel})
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
			return sshkey.CompositeSignature(pqSig, rs)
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
	failing.sign = func([]byte, []byte, string) ([]byte, error) { return nil, fmt.Errorf("Touch ID cancelled") }
	if a := signFor(req, "ssh to swan", func(string) {}, failing); len(a) != 1 || a[0] != agentFailure {
		t.Errorf("a cancelled Touch ID answered %x", a)
	}
}

// The agent signs with a YubiKey's post-quantum key where it lists one (Linux, a terminal),
// and lists it after this machine's keys with the comment of its public key.
func TestYubiKeySigner(t *testing.T) {
	t.Setenv("NIMBLE_HOME", t.TempDir())
	k := newSoftPQ(t)
	rec := keys.YubiKeyPQ{Name: "safe", Key: seal.YubiKeyPQ{MLDSAPublic: k.key.MLDSA, P384Public: k.key.P384}}
	key44, err := seal.NewMLDSA44Ed25519()
	if err != nil {
		t.Fatal(err)
	}
	pub44, _ := seal.MLDSA44Ed25519Public(key44)
	rec44 := keys.YubiKeyMLDSA44{Name: "safe", Key: seal.YubiKeyMLDSA44Ed25519{PublicKey: append(bytes.Clone(pub44.MLDSA), pub44.Ed25519...)}}
	list := yubikeySSHKeys
	defer func() { yubikeySSHKeys = list }()
	yubikeySSHKeys = func() []yubikeySSHKey { return nil }
	if agentSigner.has(k.key.Blob()) || len(yubikeyIdentities()) != 0 {
		t.Fatal("a YubiKey key without a terminal")
	}
	yubikeySSHKeys = func() []yubikeySSHKey {
		return yubikeySSHKeysOf([]keys.YubiKeyPQ{rec}, []keys.YubiKeyMLDSA44{rec44})
	}
	for _, blob := range [][]byte{k.key.Blob(), pub44.Blob()} {
		if !agentSigner.has(blob) || !yubikeySigner.has(blob) {
			t.Fatal("the agent doesn't take the YubiKey's keys")
		}
	}
	if agentSigner.has(newSoftPQ(t).key.Blob()) {
		t.Fatal("the agent takes a key that is neither this machine's nor a YubiKey's")
	}
	ids := yubikeyIdentities()
	if len(ids) != 2 || !bytes.Equal(ids[0].Blob, k.key.Blob()) || !bytes.Equal(ids[1].Blob, pub44.Blob()) || ids[0].Comment != "yubikey-safe" || ids[1].Comment != "yubikey-safe" {
		t.Fatalf("identities %+v", ids)
	}
	if ks := yubikeySSHKeys(); ks[0].typ != sshkey.CompositeType || ks[1].typ != sshkey.MLDSA44Ed25519Type || !strings.Contains(ks[0].touches, "twice") || strings.Contains(ks[1].touches, "twice") {
		t.Fatalf("keys %+v", ks)
	}
}
