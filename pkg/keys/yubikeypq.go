package keys

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/nimblescape/nimble/pkg/nimble"
	"github.com/nimblescape/nimble/seal"
)

// A YubiKey backup also has a post-quantum key, made on Linux (seal.YubiKeyPQ): an
// ssh-mldsa87-p384 key, P-384 in PIV slot 9a and ML-DSA-87 sealed for the YubiKey with
// ML-KEM-1024 (from a FIDO2 hmac-secret) + P-384 (PIV slot 9d).
//
//	keys/yubikey-pq/<name>.pub      the public key: every host authorizes it, as the backups
//	keys/yubikey-pq/<name>.yubikey  the record (seal.YubiKeyPQ): the sealed ML-DSA-87 key,
//	                                in the inventory, so that any workstation signs with the
//	                                YubiKey plugged in
//
// The record holds no private key in clear: the sealed key opens only with the YubiKey (PIV
// PIN, FIDO2 PIN and touch). Hosts get only the .pub.

// KindYubiKeyPQ is the inventory folder of the YubiKeys' post-quantum keys.
const KindYubiKeyPQ = "yubikey-pq"

// YubiKeyPQPath is the YubiKey name's post-quantum key in the inventory (without .pub or
// .yubikey).
func YubiKeyPQPath(name string) string { return nimble.RepoFile("keys", KindYubiKeyPQ, name) }

// YubiKeyPQ is a YubiKey's post-quantum key in the inventory.
type YubiKeyPQ struct {
	Name string
	Key  seal.YubiKeyPQ
}

// Blob is the key's ssh public key blob.
func (y YubiKeyPQ) Blob() []byte { return y.Key.Public().Blob() }

// LoadYubiKeyPQ reads the post-quantum key of the YubiKey name. An error that matches
// os.ErrNotExist means there is none.
func LoadYubiKeyPQ(name string) (YubiKeyPQ, error) {
	file := YubiKeyPQPath(name) + ".yubikey"
	b, err := os.ReadFile(file)
	if err != nil {
		return YubiKeyPQ{}, err
	}
	var k seal.YubiKeyPQ
	if err := json.Unmarshal(b, &k); err != nil {
		return YubiKeyPQ{}, fmt.Errorf("%s: %w", nimble.Tilde(file), err)
	}
	if err := k.Check(); err != nil {
		return YubiKeyPQ{}, fmt.Errorf("%s: %w", nimble.Tilde(file), err)
	}
	return YubiKeyPQ{Name: name, Key: k}, nil
}

// YubiKeyPQs lists the YubiKeys' post-quantum keys of the inventory.
func YubiKeyPQs() []YubiKeyPQ {
	files, _ := filepath.Glob(YubiKeyPQPath("*") + ".yubikey")
	sort.Strings(files)
	var out []YubiKeyPQ
	for _, f := range files {
		if y, err := LoadYubiKeyPQ(strings.TrimSuffix(filepath.Base(f), ".yubikey")); err == nil {
			out = append(out, y)
		}
	}
	return out
}

// SaveYubiKeyPQ writes the post-quantum key of the YubiKey name into the inventory: its
// record and its public key line. An existing record is never replaced.
func SaveYubiKeyPQ(name string, k seal.YubiKeyPQ) error {
	if err := k.Check(); err != nil {
		return err
	}
	if err := writeNew(YubiKeyPQPath(name)+".yubikey", k); err != nil {
		return err
	}
	if err := os.Chmod(YubiKeyPQPath(name)+".yubikey", 0o644); err != nil { // sealed: as the other inventory files
		return err
	}
	return writePublic(YubiKeyPQPath(name)+".pub", seal.CompositeType, k.Public().Blob(), "yubikey-"+name) // as its Ed25519 key
}

// HasYubiKeyPQ reports whether a YubiKey backup has a post-quantum key in the inventory (on a
// host: in the snapshot nimble sent).
func HasYubiKeyPQ() bool {
	for _, k := range Repo() {
		if k.Kind == KindYubiKeyPQ && k.Type == seal.CompositeType {
			return true
		}
	}
	return false
}
