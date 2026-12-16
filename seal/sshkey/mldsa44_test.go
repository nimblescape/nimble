package sshkey

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"os"
	"strings"
	"testing"
)

// draftVector reads testdata/mldsa44-ed25519/draft-vector.txt, the MLDSA44-Ed25519-SHA512 test
// vector of draft-ietf-lamps-pq-composite-sigs (message M, public key PK, private key SK,
// signature S with an empty context), as golang.org/x/crypto/ssh v0.61.0 and the OpenSSH
// regression tests use it. S is the composite signature without the ssh framing. Package
// seal reads the same file for its signer test.
func draftVector(t *testing.T) map[string][]byte {
	t.Helper()
	text, err := os.ReadFile("testdata/mldsa44-ed25519/draft-vector.txt")
	if err != nil {
		t.Fatal(err)
	}
	v := map[string][]byte{}
	for _, line := range strings.Split(strings.TrimSpace(string(text)), "\n") {
		name, value, _ := strings.Cut(line, " ")
		b, err := base64.StdEncoding.DecodeString(value)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		v[name] = b
	}
	return v
}

func mldsa44Ed25519Sig(raw []byte) []byte {
	return AppendString(AppendString(nil, []byte(MLDSA44Ed25519Type)), raw)
}

func TestMLDSA44Ed25519DraftVector(t *testing.T) {
	v := draftVector(t)
	n := mldsa.MLDSA44().PublicKeySize()
	pub, err := ParseMLDSA44Ed25519Key(AppendString(AppendString(nil, []byte(MLDSA44Ed25519Type)), v["PK"]))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pub.MLDSA, v["PK"][:n]) || !bytes.Equal(pub.Ed25519, v["PK"][n:]) {
		t.Fatal("the parts of the key are not the parts of PK")
	}
	if err := pub.Verify(v["M"], mldsa44Ed25519Sig(v["S"])); err != nil {
		t.Fatalf("the draft's signature: %v", err)
	}
	if err := pub.Verify(append(v["M"], 0), mldsa44Ed25519Sig(v["S"])); err == nil {
		t.Fatal("the draft's signature verifies for another message")
	}
}

// testMLDSA44Ed25519 is a software ssh-mldsa44-ed25519 key for the tests.
type testMLDSA44Ed25519 struct {
	pq *mldsa.PrivateKey
	ed ed25519.PrivateKey
}

func newTestMLDSA44Ed25519(t *testing.T) testMLDSA44Ed25519 {
	t.Helper()
	pq, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	_, ed, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return testMLDSA44Ed25519{pq: pq, ed: ed}
}

func (k testMLDSA44Ed25519) public() MLDSA44Ed25519Key {
	return MLDSA44Ed25519Key{MLDSA: k.pq.PublicKey().Bytes(), Ed25519: k.ed.Public().(ed25519.PublicKey)}
}

func (k testMLDSA44Ed25519) sign(t *testing.T, data []byte) []byte {
	t.Helper()
	m := MLDSA44Ed25519Message(data)
	pqSig, err := k.pq.Sign(nil, m, &mldsa.Options{Context: MLDSA44Ed25519Label})
	if err != nil {
		t.Fatal(err)
	}
	return MLDSA44Ed25519Signature(pqSig, ed25519.Sign(k.ed, m))
}

func TestMLDSA44Ed25519SignVerify(t *testing.T) {
	k := newTestMLDSA44Ed25519(t)
	pub := k.public()
	data := []byte("data")
	sig := k.sign(t, data)
	if len(sig) != 4+len(MLDSA44Ed25519Type)+4+2420+64 {
		t.Fatalf("a signature of %d bytes", len(sig))
	}
	if err := pub.Verify(data, sig); err != nil {
		t.Fatal(err)
	}
	// each half alone is refused
	for name, i := range map[string]int{"ML-DSA-44": 4 + len(MLDSA44Ed25519Type) + 4, "Ed25519": len(sig) - 1} {
		bad := bytes.Clone(sig)
		bad[i] ^= 1
		if err := pub.Verify(data, bad); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("a changed %s part: %v", name, err)
		}
	}
	if err := newTestMLDSA44Ed25519(t).public().Verify(data, sig); err == nil {
		t.Fatal("a signature verifies with another key")
	}
}

func TestMLDSA44Ed25519ParseRefuses(t *testing.T) {
	pub := newTestMLDSA44Ed25519(t).public()
	blob := pub.Blob()
	composite := CompositeKey{MLDSA: make([]byte, 2592), P384: make([]byte, 97)}
	for name, b := range map[string][]byte{
		"short":           blob[:len(blob)-1],
		"trailing":        append(bytes.Clone(blob), 0),
		"another type":    append(append([]byte{0, 0, 0, 11}, "ssh-ed25519"...), blob[4+len(MLDSA44Ed25519Type):]...),
		"mldsa87-p384":    composite.Blob(),
		"empty":           nil,
		"wrong ed25519":   func() []byte { k := pub; k.Ed25519 = k.Ed25519[:31]; return k.Blob() }(),
		"short ML-DSA-44": func() []byte { k := pub; k.MLDSA = k.MLDSA[:1311]; return k.Blob() }(),
	} {
		if _, err := ParseMLDSA44Ed25519Key(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	parsed, err := ParseMLDSA44Ed25519Key(blob)
	if err != nil || !bytes.Equal(parsed.Blob(), blob) {
		t.Fatalf("the blob does not read back: %v", err)
	}
}

// testdata/mldsa44-ed25519/openssh.* come from OpenSSH 10.6p2 (Debian testing, 2026-12-12):
// ssh-keygen -t mldsa44-ed25519, then ssh-keygen -Y sign -n file. The private key was not
// kept.
func TestMLDSA44Ed25519OpenSSHSignature(t *testing.T) {
	line, err := os.ReadFile("testdata/mldsa44-ed25519/openssh.pub")
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(string(line))
	if len(f) < 2 || f[0] != MLDSA44Ed25519Type {
		t.Fatalf("openssh.pub: %.40q", line)
	}
	blob, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ParseMLDSA44Ed25519Key(blob)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := os.ReadFile("testdata/mldsa44-ed25519/openssh.msg")
	if err != nil {
		t.Fatal(err)
	}
	armored, err := os.ReadFile("testdata/mldsa44-ed25519/openssh.msg.sig")
	if err != nil {
		t.Fatal(err)
	}
	signed, sig := sshsig(t, armored, msg, blob)
	if err := pub.Verify(signed, sig); err != nil {
		t.Fatal(err)
	}
	if err := pub.Verify(append(signed, 0), sig); err == nil {
		t.Fatal("OpenSSH's signature verifies for other data")
	}
}
