package keys

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"slices"
	"testing"

	"github.com/nimblescape/nimble/pkg/config"
	"github.com/nimblescape/nimble/seal"
	"github.com/nimblescape/nimble/seal/sshkey"
)

// mldsa44Public is the public key of a new ssh-mldsa44-ed25519 key, as the records keep it.
func mldsa44Public(t *testing.T) []byte {
	t.Helper()
	key, err := seal.NewMLDSA44Ed25519()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := seal.MLDSA44Ed25519Public(key)
	if err != nil {
		t.Fatal(err)
	}
	return append(bytes.Clone(pub.MLDSA), pub.Ed25519...)
}

// mldsa44HelperKey is a Mac's ssh-mldsa44-ed25519 key as the enclave helper seals it, with
// placeholders for the Secure Enclave's handles and the seal.
func mldsa44HelperKey(t *testing.T) seal.MLDSA44Ed25519HelperKey {
	return seal.MLDSA44Ed25519HelperKey{SealerKey: []byte("sealer"), SealerKEMKey: []byte("sealer kem"),
		Sealed: make([]byte, seal.SealedMLDSA44Ed25519Size), PublicKey: mldsa44Public(t)}
}

func TestLocalMLDSA44(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	if _, err := LoadMLDSA44("ssh"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("no key yet: %v", err)
	}
	k := mldsa44HelperKey(t)
	if err := SaveMLDSA44("ssh", k, "mac-ssh"); err != nil {
		t.Fatal(err)
	}
	if err := SaveMLDSA44("ssh", mldsa44HelperKey(t), "mac-ssh"); err == nil {
		t.Error("an existing key was replaced: its Secure Enclave keys would be lost")
	}
	if info, err := os.Stat(MLDSA44Path("ssh") + ".enclave"); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the sealed key: %v %v", info, err)
	}
	pub := Parse(readFile(t, MLDSA44Path("ssh")+".pub"))
	if pub.Type != sshkey.MLDSA44Ed25519Type || pub.Comment != "mac-ssh" || pub.Key != base64.StdEncoding.EncodeToString(k.Blob()) {
		t.Errorf("public key line %+v", pub)
	}
	l, err := LoadMLDSA44("ssh")
	if err != nil || l.Label != "ssh" || !bytes.Equal(l.Blob(), k.Blob()) {
		t.Fatalf("load: %+v %v", l, err)
	}
	if err := SaveMLDSA44("htl", mldsa44HelperKey(t), "mac-htl"); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(MLDSA44Path("bad")+".enclave", []byte("{}"), 0o600)
	var labels []string
	for _, l := range LocalMLDSA44s() {
		labels = append(labels, l.Label)
	}
	if !slices.Equal(labels, []string{"htl", "ssh"}) {
		t.Errorf("local keys %v (an unreadable file is left out)", labels)
	}
	os.Remove(MLDSA44Path("ssh") + ".pub")
	if err := WriteMLDSA44Public(l, "mac-ssh"); err != nil || Parse(readFile(t, MLDSA44Path("ssh")+".pub")).ID() != pub.ID() {
		t.Errorf("rewritten: %v", err)
	}
}

func TestYubiKeyMLDSA44Repo(t *testing.T) {
	t.Setenv("NIMBLE_HOME", t.TempDir())
	if _, err := LoadYubiKeyMLDSA44("safe"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadYubiKeyMLDSA44 of none: %v", err)
	}
	if err := SaveYubiKeyMLDSA44("safe", seal.YubiKeyMLDSA44Ed25519{Serial: 1}); err == nil {
		t.Fatal("an incomplete record was saved")
	}
	sealer, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k := seal.YubiKeyMLDSA44Ed25519{Serial: 12345678, Credential: []byte("credential"), KEMPublic: make([]byte, 1568),
		SealerPublic: sealer.PublicKey().Bytes(), PublicKey: mldsa44Public(t), Sealed: make([]byte, seal.SealedYubiKeyMLDSA44Ed25519Size)}
	if err := SaveYubiKeyMLDSA44("safe", k); err != nil {
		t.Fatal(err)
	}
	if err := SaveYubiKeyMLDSA44("safe", k); err == nil {
		t.Fatal("a record was replaced")
	}
	if fi, err := os.Stat(YubiKeyMLDSA44Path("safe") + ".yubikey"); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("the record's mode: %v %v", fi, err)
	}
	got, err := LoadYubiKeyMLDSA44("safe")
	if err != nil || got.Key.Serial != k.Serial || !bytes.Equal(got.Blob(), k.Blob()) {
		t.Fatalf("LoadYubiKeyMLDSA44 = %+v %v", got, err)
	}
	os.WriteFile(YubiKeyMLDSA44Path("odd")+".yubikey", []byte("{}"), 0o644) // a broken record is left out
	if ys := YubiKeyMLDSA44s(); len(ys) != 1 || ys[0].Name != "safe" {
		t.Fatalf("YubiKeyMLDSA44s = %+v", ys)
	}
	line := sshkey.MLDSA44Ed25519Type + " " + base64.StdEncoding.EncodeToString(k.Blob()) + " yubikey-safe"
	for _, d := range []config.Domain{{Name: "home", Label: "ssh"}, {Name: "work", Label: "htl"}} {
		pq := PostQuantum(d)
		if len(pq) != 1 || pq[0].Kind != KindYubiKeyMLDSA44 || pq[0].Line() != line {
			t.Errorf("domain %s: post-quantum %+v, want the YubiKey's key in every domain", d.Name, pq)
		}
	}
	if !BackupHas([]string{sshkey.MLDSA44Ed25519Type}) || BackupHas([]string{sshkey.CompositeType}) {
		t.Error("BackupHas")
	}
}
