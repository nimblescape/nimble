package seal

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"os"
	"strings"
	"testing"
)

// testdata/mldsa44-ed25519/draft-vector.txt is the MLDSA44-Ed25519-SHA512 test vector of
// draft-ietf-lamps-pq-composite-sigs (message M, public key PK, private key SK, signature S
// with an empty context), as golang.org/x/crypto/ssh v0.61.0 and the OpenSSH regression
// tests use it. S is the composite signature without the ssh framing.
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
	var b bytes.Buffer
	putString(&b, []byte(MLDSA44Ed25519Type))
	putString(&b, raw)
	return b.Bytes()
}

func TestMLDSA44Ed25519DraftVector(t *testing.T) {
	v := draftVector(t)
	pub, err := MLDSA44Ed25519Public(v["SK"])
	if err != nil {
		t.Fatal(err)
	}
	if got := append(append([]byte(nil), pub.MLDSA...), pub.Ed25519...); !bytes.Equal(got, v["PK"]) {
		t.Fatal("the public key of SK is not PK")
	}
	parsed, err := ParseMLDSA44Ed25519Key(pub.Blob())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(parsed.Blob(), pub.Blob()) {
		t.Fatal("the blob does not read back")
	}
	if err := pub.Verify(v["M"], mldsa44Ed25519Sig(v["S"])); err != nil {
		t.Fatalf("the draft's signature: %v", err)
	}
	if err := pub.Verify(append(v["M"], 0), mldsa44Ed25519Sig(v["S"])); err == nil {
		t.Fatal("the draft's signature verifies for another message")
	}
	sig, err := SignMLDSA44Ed25519(v["SK"], pub, v["M"])
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != 4+len(MLDSA44Ed25519Type)+4+2420+64 {
		t.Fatalf("a signature of %d bytes", len(sig))
	}
	// each half alone is refused
	for _, i := range []int{4 + len(MLDSA44Ed25519Type) + 4, len(sig) - 1} {
		bad := bytes.Clone(sig)
		bad[i] ^= 1
		if err := pub.Verify(v["M"], bad); err == nil {
			t.Fatalf("a signature with byte %d changed verifies", i)
		}
	}
}

func TestMLDSA44Ed25519NewKey(t *testing.T) {
	key, err := NewMLDSA44Ed25519()
	if err != nil {
		t.Fatal(err)
	}
	if len(key) != MLDSA44Ed25519KeySize {
		t.Fatalf("a key of %d bytes", len(key))
	}
	pub, err := MLDSA44Ed25519Public(key)
	if err != nil {
		t.Fatal(err)
	}
	if len(pub.MLDSA) != mldsa.MLDSA44().PublicKeySize() || len(pub.Ed25519) != ed25519.PublicKeySize {
		t.Fatal("public key sizes")
	}
	data := []byte("data")
	sig, err := SignMLDSA44Ed25519(key, pub, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.Verify(data, sig); err != nil {
		t.Fatal(err)
	}
	other, _ := NewMLDSA44Ed25519()
	if _, err := SignMLDSA44Ed25519(other, pub, data); err == nil || !strings.Contains(err.Error(), "not the key's") {
		t.Fatalf("signed with another key: %v", err)
	}
	if _, err := SignMLDSA44Ed25519(key[:63], pub, data); err == nil {
		t.Fatal("signed with a short key")
	}
}

func TestMLDSA44Ed25519ParseRefuses(t *testing.T) {
	key, _ := NewMLDSA44Ed25519()
	pub, _ := MLDSA44Ed25519Public(key)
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
