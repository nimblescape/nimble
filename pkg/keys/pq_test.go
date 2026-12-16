package keys

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nimblescape/nimble/pkg/config"
	"github.com/nimblescape/nimble/seal"
	"github.com/nimblescape/nimble/seal/sshkey"
)

// helperKey is a key as the enclave helper makes it, with software keys in place of the
// Secure Enclave's handles.
func helperKey(t *testing.T) seal.HelperKey {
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
	return seal.HelperKey{MLDSAKey: []byte("handle"), MLDSAPublic: pq.PublicKey().Bytes(),
		SealerKey: []byte("sealer"), SealerKEMKey: []byte("sealer kem"),
		SealedP384: make([]byte, seal.SealedP384Size), P384Public: q}
}

func TestPostQuantumRepo(t *testing.T) {
	repo := t.TempDir()
	t.Setenv("NIMBLE_HOME", repo)
	w := func(rel, body string) {
		p := filepath.Join(repo, rel)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(body), 0o644)
	}
	w("keys/enclave/mac-ssh.pub", "sk-ecdsa-sha2-nistp256@openssh.com AAAA mac-ssh\n")
	w("keys/pq/mac-ssh.pub", "ssh-mldsa87-p384 BBBB mac-ssh\n")
	w("keys/pq/mac-htl.pub", "ssh-mldsa87-p384 CCCC mac-htl\n")
	w("keys/pq/odd-ssh.pub", "ssh-ed25519 DDDD odd-ssh\n") // not a post-quantum key
	w("keys/yubikey/safe.pub", "sk-ssh-ed25519@openssh.com EEEE safe\n")
	w("keys/mldsa44-ed25519/mac-ssh.pub", "ssh-mldsa44-ed25519 FFFF mac-ssh\n")
	w("keys/mldsa44-ed25519/mac-htl.pub", "ssh-mldsa44-ed25519 GGGG mac-htl\n")
	w("keys/mldsa44-ed25519/odd-ssh.pub", "ssh-mldsa87-p384 HHHH odd-ssh\n") // not of its folder's type
	w("keys/yubikey-pq/safe.pub", "ssh-mldsa87-p384 IIII yubikey-safe\n")
	w("keys/yubikey-mldsa44-ed25519/safe.pub", "ssh-mldsa44-ed25519 JJJJ yubikey-safe\n")
	w("keys/yubikey-mldsa44-ed25519/odd.pub", "ssh-ed25519 KKKK odd\n") // not of its folder's type
	d := config.Domain{Name: "home", Label: "ssh"}

	var trusted []string
	for _, k := range Trusted(d) {
		trusted = append(trusted, k.Kind+"/"+k.Name)
	}
	if len(trusted) != 2 || trusted[0] != "enclave/mac-ssh" || trusted[1] != "yubikey/safe" {
		t.Errorf("trusted %v: the post-quantum keys are apart", trusted)
	}
	var pq []string
	for _, k := range PostQuantum(d) {
		pq = append(pq, k.Kind+"/"+k.Machine+"/"+k.Label+": "+k.Line())
	}
	want := []string{
		"pq/mac/ssh: ssh-mldsa87-p384 BBBB mac-ssh",
		"mldsa44-ed25519/mac/ssh: ssh-mldsa44-ed25519 FFFF mac-ssh",
		"yubikey-pq//: ssh-mldsa87-p384 IIII yubikey-safe",
		"yubikey-mldsa44-ed25519//: ssh-mldsa44-ed25519 JJJJ yubikey-safe",
	}
	if !slices.Equal(pq, want) {
		t.Errorf("post-quantum\n%s\nwant\n%s", strings.Join(pq, "\n"), strings.Join(want, "\n"))
	}
	if !BackupHas([]string{"ssh-mldsa44-ed25519", "ssh-mldsa44-ed25519-cert"}) || !BackupHas([]string{"ssh-ed25519", "sk-ssh-ed25519@openssh.com"}) || BackupHas([]string{"ssh-mldsa65"}) {
		t.Error("BackupHas")
	}
}

func TestAccepts(t *testing.T) {
	sshdT := "port 22\npubkeyacceptedalgorithms ssh-ed25519,ssh-mldsa87-p384,rsa-sha2-512\nkexalgorithms mlkem768x25519-sha256\n"
	if !Accepts(sshdT, sshkey.CompositeType) {
		t.Error("the type is in the list")
	}
	for _, out := range []string{
		"pubkeyacceptedalgorithms ssh-ed25519,ssh-mldsa87-p384-cert\n", // only its certificates
		"hostkeyalgorithms ssh-mldsa87-p384\npubkeyacceptedalgorithms ssh-ed25519\n",
		"",
	} {
		if Accepts(out, sshkey.CompositeType) {
			t.Errorf("accepted in %q", out)
		}
	}
	if !Accepts("PubkeyAcceptedAlgorithms ssh-mldsa87-p384\n", sshkey.CompositeType) {
		t.Error("ssh -G and sshd -T print the keyword in lower case, but either case means it")
	}
}

func TestLocalPQ(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if _, err := LoadPQ("ssh"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("no key yet: %v", err)
	}
	k := helperKey(t)
	if err := SavePQ("ssh", k, "mac-ssh"); err != nil {
		t.Fatal(err)
	}
	if err := SavePQ("ssh", helperKey(t), "mac-ssh"); err == nil {
		t.Error("an existing key was replaced: its Secure Enclave key would be lost")
	}
	info, err := os.Stat(PQPath("ssh") + ".enclave")
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("handles: %v %v", info, err)
	}
	pub := Parse(readFile(t, PQPath("ssh")+".pub"))
	if pub.Type != sshkey.CompositeType || pub.Comment != "mac-ssh" || pub.Key != base64.StdEncoding.EncodeToString(k.Public().Blob()) {
		t.Errorf("public key line %+v", pub)
	}
	l, err := LoadPQ("ssh")
	if err != nil || string(l.Key.MLDSAKey) != "handle" || l.Label != "ssh" {
		t.Fatalf("load: %+v %v", l, err)
	}
	if err := SavePQ("htl", helperKey(t), "mac-htl"); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(PQPath("bad")+".enclave", []byte("{"), 0o600)
	old := helperKey(t) // an older nimble sealed the P-384 key for P-256 alone
	old.SealerKEMKey, old.SealedP384 = nil, []byte("sealed")
	if err := SavePQ("old", old, "mac-old"); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPQ("old"); !errors.Is(err, seal.ErrOldHelperKey) {
		t.Errorf("a key of an older nimble: %v", err)
	}
	var labels []string
	for _, l := range LocalPQs() {
		labels = append(labels, l.Label)
	}
	if len(labels) != 2 || labels[0] != "htl" || labels[1] != "ssh" {
		t.Errorf("local keys %v (an unreadable file is left out)", labels)
	}

	// the public key line comes back when it is gone, and stays when it is right
	os.Remove(PQPath("ssh") + ".pub")
	if err := WritePQPublic(l, "mac-ssh"); err != nil || Parse(readFile(t, PQPath("ssh")+".pub")).ID() != pub.ID() {
		t.Errorf("rewritten: %v", err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// yubikeyPQ is a YubiKey's post-quantum key record with software keys.
func yubikeyPQ(t *testing.T) seal.YubiKeyPQ {
	t.Helper()
	h := helperKey(t)
	sealer, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return seal.YubiKeyPQ{Serial: 12345678, Credential: []byte("credential"), KEMPublic: make([]byte, 1568),
		SealerPublic: sealer.PublicKey().Bytes(), P384Public: h.P384Public, MLDSAPublic: h.MLDSAPublic,
		SealedMLDSA: make([]byte, seal.SealedMLDSASize)}
}

func TestYubiKeyPQRepo(t *testing.T) {
	repo := t.TempDir()
	t.Setenv("NIMBLE_HOME", repo)
	if BackupHas([]string{sshkey.CompositeType}) || len(YubiKeyPQs()) != 0 {
		t.Fatal("an empty inventory has a YubiKey post-quantum key")
	}
	if _, err := LoadYubiKeyPQ("safe"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadYubiKeyPQ of none: %v", err)
	}
	if err := SaveYubiKeyPQ("safe", seal.YubiKeyPQ{Serial: 1}); err == nil {
		t.Fatal("an incomplete record was saved")
	}
	k := yubikeyPQ(t)
	if err := SaveYubiKeyPQ("safe", k); err != nil {
		t.Fatal(err)
	}
	if err := SaveYubiKeyPQ("safe", k); err == nil {
		t.Fatal("a record was replaced")
	}
	got, err := LoadYubiKeyPQ("safe")
	if err != nil || got.Key.Serial != k.Serial || !bytes.Equal(got.Key.SealedMLDSA, k.SealedMLDSA) || !bytes.Equal(got.Blob(), k.Public().Blob()) {
		t.Fatalf("LoadYubiKeyPQ = %+v %v", got, err)
	}
	if fi, err := os.Stat(YubiKeyPQPath("safe") + ".yubikey"); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("the record's mode: %v %v", fi, err)
	}
	if !BackupHas([]string{sshkey.CompositeType}) || len(YubiKeyPQs()) != 1 {
		t.Fatal("the saved key is not in the inventory")
	}
	line := sshkey.CompositeType + " " + base64.StdEncoding.EncodeToString(k.Public().Blob()) + " yubikey-safe"
	for _, d := range []config.Domain{{Name: "home", Label: "ssh"}, {Name: "work", Label: "htl"}} {
		pq := PostQuantum(d)
		if len(pq) != 1 || pq[0].Kind != KindYubiKeyPQ || pq[0].Line() != line {
			t.Errorf("domain %s: post-quantum %+v, want the YubiKey's key in every domain", d.Name, pq)
		}
		if len(Trusted(d)) != 0 {
			t.Errorf("domain %s: the YubiKey's post-quantum key is trusted as a last key", d.Name)
		}
	}
	os.WriteFile(YubiKeyPQPath("odd")+".yubikey", []byte("{}"), 0o644) // a broken record is left out
	if len(YubiKeyPQs()) != 1 {
		t.Error("a broken record is listed")
	}
}
