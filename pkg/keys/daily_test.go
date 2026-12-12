package keys

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"slices"
	"testing"

	"github.com/nimblescape/nimble/seal"
)

// dailyKey is a daily key as the enclave helper makes it, with stand-ins for the Secure
// Enclave's handles and the sealed key.
func dailyKey(t *testing.T) seal.Ed25519HelperKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return seal.Ed25519HelperKey{SealerKey: []byte("sealer"), SealerKEMKey: []byte("sealer kem"),
		SealedEd25519: make([]byte, seal.SealedEd25519Size), Ed25519Public: pub}
}

func TestLocalDaily(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if _, err := LoadDaily("ssh"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("no key yet: %v", err)
	}
	k := dailyKey(t)
	if err := SaveDaily(DailyPath("ssh"), k, "mac-ssh"); err != nil {
		t.Fatal(err)
	}
	if err := SaveDaily(DailyPath("ssh"), dailyKey(t), "mac-ssh"); err == nil {
		t.Error("an existing key was replaced: its Secure Enclave keys would be lost")
	}
	info, err := os.Stat(DailyPath("ssh") + ".enclave")
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("sealed key: %v %v", info, err)
	}
	pub := Parse(readFile(t, DailyPath("ssh")+".pub"))
	if pub.Type != "ssh-ed25519" || pub.Comment != "mac-ssh" || pub.Key != base64.StdEncoding.EncodeToString(k.Blob()) {
		t.Errorf("public key line %+v", pub)
	}
	l, err := LoadDaily("ssh")
	if err != nil || l.Old || l.Label != "ssh" || l.Line() != pub.ID() {
		t.Fatalf("load: %+v %v", l, err)
	}

	// a renewal: the key in use becomes the old one, the new one takes its place
	if err := SaveDaily(DailyPath("ssh")+".new", dailyKey(t), "mac-ssh"); err != nil {
		t.Fatal(err)
	}
	if err := MoveDaily(DailyPath("ssh"), DailyPath("ssh")+".old"); err != nil {
		t.Fatal(err)
	}
	if err := MoveDaily(DailyPath("ssh")+".new", DailyPath("ssh")); err != nil {
		t.Fatal(err)
	}
	old, err := LoadOldDaily("ssh")
	if err != nil || !old.Old || old.Line() != pub.ID() {
		t.Fatalf("old key: %+v %v", old, err)
	}
	var got []string
	for _, l := range LocalDailies() {
		got = append(got, l.Path())
	}
	if want := []string{DailyPath("ssh"), DailyPath("ssh") + ".old"}; !slices.Equal(got, want) {
		t.Errorf("local keys %v, want %v", got, want)
	}
	if ids, want := DailyIdentities("ssh"), []string{DailyPath("ssh"), DailyPath("ssh") + ".old"}; !slices.Equal(ids, want) {
		t.Errorf("identities %v, want %v", ids, want)
	}

	// a broken file is left out, and LoadDaily says why
	os.WriteFile(DailyPath("htl")+".enclave", []byte(`{"sealerKey":"c2VhbGVy"}`), 0o600)
	if _, err := LoadDaily("htl"); err == nil {
		t.Error("a key of the wrong form was taken")
	}
	if n := len(LocalDailies()); n != 2 {
		t.Errorf("%d local keys, want 2", n)
	}

	if err := DropOldDaily("ssh"); err != nil {
		t.Fatal(err)
	}
	if ids := DailyIdentities("ssh"); !slices.Equal(ids, []string{DailyPath("ssh")}) {
		t.Errorf("after the drop: %v", ids)
	}
	if _, err := LoadDaily("ssh"); err != nil {
		t.Errorf("the key in use went too: %v", err)
	}
}

// The P-256 key of the Secure Enclave is the old key of the switch to the sealed key: ssh
// offers it after the sealed one, and it goes only once the Mac has a sealed key.
func TestOldP256Daily(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	os.MkdirAll(home+"/.ssh", 0o700)
	for _, f := range []string{SKHandlePath("ssh"), SKHandlePath("ssh") + ".pub"} {
		os.WriteFile(f, []byte("sk-ecdsa-sha2-nistp256@openssh.com AAAA mac-ssh\n"), 0o600)
	}
	if ids, want := DailyIdentities("ssh"), []string{DailyPath("ssh"), SKHandlePath("ssh")}; !slices.Equal(ids, want) {
		t.Errorf("identities %v, want %v", ids, want)
	}
	if err := DropOldDaily("ssh"); err == nil {
		t.Error("the only daily key was removed")
	}
	if err := SaveDaily(DailyPath("ssh"), dailyKey(t), "mac-ssh"); err != nil {
		t.Fatal(err)
	}
	if err := DropOldDaily("ssh"); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{SKHandlePath("ssh"), SKHandlePath("ssh") + ".pub"} {
		if _, err := os.Stat(f); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s stays: %v", f, err)
		}
	}
	if old := OldDailies("ssh"); len(old) != 0 {
		t.Errorf("old keys %v", old)
	}
}
