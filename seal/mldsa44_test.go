package seal

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"os"
	"strings"
	"testing"

	"github.com/nimblescape/nimble/seal/sshkey"
)

// The MLDSA44-Ed25519-SHA512 test vector of draft-ietf-lamps-pq-composite-sigs (message M,
// private key SK, public key PK): package sshkey keeps it with its verify tests.
func draftVector(t *testing.T) map[string][]byte {
	t.Helper()
	text, err := os.ReadFile("sshkey/testdata/mldsa44-ed25519/draft-vector.txt")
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

func TestMLDSA44Ed25519DraftVector(t *testing.T) {
	v := draftVector(t)
	pub, err := MLDSA44Ed25519Public(v["SK"])
	if err != nil {
		t.Fatal(err)
	}
	if got := joinMLDSA44Ed25519(pub); !bytes.Equal(got, v["PK"]) {
		t.Fatal("the public key of SK is not PK")
	}
	if got := splitMLDSA44Ed25519(v["PK"]); !bytes.Equal(got.Blob(), pub.Blob()) {
		t.Fatal("PK does not split into the key")
	}
	sig, err := SignMLDSA44Ed25519(v["SK"], pub, v["M"])
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.Verify(v["M"], sig); err != nil {
		t.Fatal(err)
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
	if _, err := sshkey.ParseMLDSA44Ed25519Key(pub.Blob()); err != nil {
		t.Fatal(err)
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
