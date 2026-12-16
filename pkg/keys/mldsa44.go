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
	"github.com/nimblescape/nimble/seal/sshkey"
)

// Each Mac label and each YubiKey backup also has an ssh-mldsa44-ed25519 key (ML-DSA-44 +
// Ed25519, sshkey.MLDSA44Ed25519Type), the level below ssh-mldsa87-p384: a host whose OpenSSH
// has ssh-mldsa44-ed25519 but not ssh-mldsa87-p384 (OpenSSH 10.6) takes only these keys
// (harden.SSHDUserKeys). Go makes the key and signs with it; the key is sealed.
//
//	~/.ssh/id_mldsa44_ed25519_<label>.pub        a Mac's public key, ssh's IdentityFile
//	~/.ssh/id_mldsa44_ed25519_<label>.enclave    its sealed key and the Secure Enclave handles
//	                                             (seal.MLDSA44Ed25519HelperKey): ML-KEM-1024 +
//	                                             P-256 in the Secure Enclave
//	keys/mldsa44-ed25519/<mac>-<label>.pub       in the inventory, next to the daily key
//	keys/yubikey-mldsa44-ed25519/<name>.pub      a YubiKey's public key: every host authorizes
//	                                             it, as the backups
//	keys/yubikey-mldsa44-ed25519/<name>.yubikey  its record (seal.YubiKeyMLDSA44Ed25519), sealed
//	                                             for the YubiKey: ML-KEM-1024 (FIDO2
//	                                             hmac-secret) + P-384 (PIV slot 9d)
//
// There is no private key file in clear. nimble agent lists the keys and signs with them: a
// Mac's after one Touch ID, a YubiKey's on Linux with its PINs and a touch.

const (
	// KindMLDSA44 is the inventory folder of the Macs' ssh-mldsa44-ed25519 keys.
	KindMLDSA44 = "mldsa44-ed25519"
	// KindYubiKeyMLDSA44 is the inventory folder of the YubiKeys' ssh-mldsa44-ed25519 keys.
	KindYubiKeyMLDSA44 = "yubikey-mldsa44-ed25519"
)

// MLDSA44Path is where this Mac's ssh-mldsa44-ed25519 key for label lives (without .pub or
// .enclave).
func MLDSA44Path(label string) string {
	return filepath.Join(nimble.Home(), ".ssh", "id_mldsa44_ed25519_"+label)
}

// checked is a key record that can tell whether nimble can use it.
type checked interface{ Check() error }

// loadRecord reads a key record (JSON) from file and checks it. An error that matches
// os.ErrNotExist means there is none.
func loadRecord[T checked](file string) (T, error) {
	var k, none T
	b, err := os.ReadFile(file)
	if err != nil {
		return none, err
	}
	if err := json.Unmarshal(b, &k); err != nil {
		return none, fmt.Errorf("%s: %w", nimble.Tilde(file), err)
	}
	if err := k.Check(); err != nil {
		return none, fmt.Errorf("%s: %w", nimble.Tilde(file), err)
	}
	return k, nil
}

// LocalMLDSA44 is one of this Mac's ssh-mldsa44-ed25519 keys: the one in use, or the old one
// that a renewal keeps until every host has the new one (nimble key enclave renew).
type LocalMLDSA44 struct {
	Label string
	Old   bool
	Key   seal.MLDSA44Ed25519HelperKey
}

// Path is the key's file path without .pub or .enclave.
func (l LocalMLDSA44) Path() string { return oldPath(MLDSA44Path(l.Label), l.Old) }

// Blob is the key's ssh public key blob.
func (l LocalMLDSA44) Blob() []byte { return l.Key.Blob() }

// LoadMLDSA44 reads this Mac's ssh-mldsa44-ed25519 key for label. An error that matches
// os.ErrNotExist means there is none.
func LoadMLDSA44(label string) (LocalMLDSA44, error) { return loadMLDSA44(label, false) }

func loadMLDSA44(label string, old bool) (LocalMLDSA44, error) {
	l := LocalMLDSA44{Label: label, Old: old}
	k, err := loadRecord[seal.MLDSA44Ed25519HelperKey](l.Path() + ".enclave")
	if err != nil {
		return LocalMLDSA44{}, err
	}
	l.Key = k
	return l, nil
}

// LocalMLDSA44s lists this Mac's ssh-mldsa44-ed25519 keys by label, each in use one before its
// old one. Files it can't read are left out.
func LocalMLDSA44s() []LocalMLDSA44 {
	var out []LocalMLDSA44
	for _, f := range localLabels(MLDSA44Path("")) {
		if l, err := loadMLDSA44(f.label, f.old); err == nil {
			out = append(out, l)
		}
	}
	return out
}

// SaveMLDSA44 writes this Mac's ssh-mldsa44-ed25519 key for label: its sealed key and handles
// (mode 600) and its public key line, with comment. An existing key is never replaced: its
// Secure Enclave keys would be lost with the file.
func SaveMLDSA44(label string, k seal.MLDSA44Ed25519HelperKey, comment string) error {
	if err := writeNew(MLDSA44Path(label)+".enclave", k); err != nil {
		return err
	}
	return WriteMLDSA44Public(LocalMLDSA44{Label: label, Key: k}, comment)
}

// WriteMLDSA44Public (re)writes the public key line of a local ssh-mldsa44-ed25519 key, unless
// the file already holds this key.
func WriteMLDSA44Public(l LocalMLDSA44, comment string) error {
	return writePublic(l.Path()+".pub", sshkey.MLDSA44Ed25519Type, l.Blob(), comment)
}

// YubiKeyMLDSA44Path is the YubiKey name's ssh-mldsa44-ed25519 key in the inventory (without
// .pub or .yubikey).
func YubiKeyMLDSA44Path(name string) string {
	return nimble.RepoFile("keys", KindYubiKeyMLDSA44, name)
}

// YubiKeyMLDSA44 is a YubiKey's ssh-mldsa44-ed25519 key in the inventory.
type YubiKeyMLDSA44 struct {
	Name string
	Key  seal.YubiKeyMLDSA44Ed25519
}

// Blob is the key's ssh public key blob.
func (y YubiKeyMLDSA44) Blob() []byte { return y.Key.Blob() }

// LoadYubiKeyMLDSA44 reads the ssh-mldsa44-ed25519 key of the YubiKey name. An error that
// matches os.ErrNotExist means there is none.
func LoadYubiKeyMLDSA44(name string) (YubiKeyMLDSA44, error) {
	k, err := loadRecord[seal.YubiKeyMLDSA44Ed25519](YubiKeyMLDSA44Path(name) + ".yubikey")
	if err != nil {
		return YubiKeyMLDSA44{}, err
	}
	return YubiKeyMLDSA44{Name: name, Key: k}, nil
}

// YubiKeyMLDSA44s lists the YubiKeys' ssh-mldsa44-ed25519 keys of the inventory.
func YubiKeyMLDSA44s() []YubiKeyMLDSA44 {
	files, _ := filepath.Glob(YubiKeyMLDSA44Path("*") + ".yubikey")
	sort.Strings(files)
	var out []YubiKeyMLDSA44
	for _, f := range files {
		if y, err := LoadYubiKeyMLDSA44(strings.TrimSuffix(filepath.Base(f), ".yubikey")); err == nil {
			out = append(out, y)
		}
	}
	return out
}

// SaveYubiKeyMLDSA44 writes the ssh-mldsa44-ed25519 key of the YubiKey name into the
// inventory: its record (sealed, so mode 644 as the other inventory files) and its public key
// line. An existing record is never replaced.
func SaveYubiKeyMLDSA44(name string, k seal.YubiKeyMLDSA44Ed25519) error {
	if err := k.Check(); err != nil {
		return err
	}
	file := YubiKeyMLDSA44Path(name) + ".yubikey"
	if err := writeNew(file, k); err != nil {
		return err
	}
	if err := os.Chmod(file, 0o644); err != nil {
		return err
	}
	return writePublic(YubiKeyMLDSA44Path(name)+".pub", sshkey.MLDSA44Ed25519Type, k.Blob(), "yubikey-"+name)
}
