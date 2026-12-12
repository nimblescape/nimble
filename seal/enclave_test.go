package seal

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// writeSealKey writes the file of a sealing key with id, as the helper makes it (old: as an
// older nimble made it, with the P-384 key sealed for P-256 alone), and returns its recipient.
func writeSealKey(t *testing.T, id byte, old bool) Recipient {
	t.Helper()
	k, _ := newKey(t, "enclave/mac")
	public := k.public()
	sk := EnclaveSealKey{
		ID:           []byte{id, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
		KEMKey:       []byte("handle"),
		KEMPublic:    public[:len(public)-97],
		SealerKey:    []byte("handle"),
		SealerKEMKey: []byte("handle"),
		SealedP384:   make([]byte, SealedP384Size),
		P384Public:   public[len(public)-97:],
	}
	if old {
		sk.SealerKEMKey, sk.SealedP384 = nil, make([]byte, 65+12+48+16)
	}
	data, err := json.Marshal(sk)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(LocalKeysDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(enclaveKeyPath(sk.ID), data, 0o600); err != nil {
		t.Fatal(err)
	}
	return sk.Recipient("enclave/mac")
}

// The file of a sealing key that an older nimble made is found as such and goes on remove; a
// key file that works stays.
func TestOldEnclaveKey(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	old, current := writeSealKey(t, 1, true), writeSealKey(t, 2, false)

	if !OldEnclaveKey(old) || OldEnclaveKey(current) {
		t.Fatalf("old %v, current %v", OldEnclaveKey(old), OldEnclaveKey(current))
	}
	if OldEnclaveKey(Recipient{Kind: KindEnclave, Handle: make([]byte, 16)}) {
		t.Error("a key with no file here is old")
	}
	if path, err := RemoveOldEnclaveKey(current); err != nil || path != "" {
		t.Fatalf("a working key: %q %v", path, err)
	}
	path, err := RemoveOldEnclaveKey(old)
	if err != nil || filepath.Base(path) != "01"+"0102030405060708090a0b0c0d0e0f"+".enclave" {
		t.Fatalf("the old key: %q %v", path, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("the old key file is still there")
	}
	if _, err := os.Stat(enclaveKeyPath(current.Handle)); err != nil {
		t.Error("the working key file is gone")
	}
}
