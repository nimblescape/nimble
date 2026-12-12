package keys

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/nimblescape/nimble/pkg/nimble"
	"github.com/nimblescape/nimble/seal"
)

// The daily key of a Mac for a label is an Ed25519 key (ssh-ed25519). The enclave helper
// seals it with ML-KEM-1024 + P-256, two keys of the Secure Enclave, and nimble agent signs
// with it after one Touch ID for each signature (seal.Ed25519HelperKey). P-256 only seals
// the key together with ML-KEM-1024: no host relies on a P-256 key of the Secure Enclave
// alone.
//
//	~/.ssh/id_ed25519_enclave_<label>.pub      the public key, ssh's IdentityFile
//	~/.ssh/id_ed25519_enclave_<label>.enclave  the sealed key and the Secure Enclave handles
//	~/.ssh/id_ed25519_enclave_<label>.old.*    the key before a renewal, during the handover
//	keys/enclave/<mac>-<label>.pub             in the inventory
//
// There is no private key file: nimble agent lists the key and signs with it. The handles
// work only in this Mac's Secure Enclave, and the key is lost with the file.
//
// The daily key before it was a P-256 key in the Secure Enclave that sc_auth made, with the
// key handle ~/.ssh/id_ecdsa_sk_rk_<label> (SKHandlePath). nimble key enclave replaces it with
// a handover: the old key stays on the Mac until every host has the new one, and then nimble
// deletes it (DropOldDaily).

// DailyPath is where this Mac's daily key for label lives (without .pub or .enclave).
func DailyPath(label string) string {
	return filepath.Join(nimble.Home(), ".ssh", "id_ed25519_enclave_"+label)
}

// LocalDaily is one of this Mac's daily keys: the one in use, or the old one of a handover.
type LocalDaily struct {
	Label string
	Old   bool
	Key   seal.Ed25519HelperKey
}

// Path is the key's file path without .pub or .enclave.
func (l LocalDaily) Path() string {
	if l.Old {
		return DailyPath(l.Label) + ".old"
	}
	return DailyPath(l.Label)
}

// Blob is the key's ssh public key blob.
func (l LocalDaily) Blob() []byte { return l.Key.Blob() }

// Line is the key's public key line without a comment.
func (l LocalDaily) Line() string {
	return seal.Ed25519Type + " " + base64.StdEncoding.EncodeToString(l.Blob())
}

// LoadDaily reads this Mac's daily key for label. An error that matches os.ErrNotExist means
// there is none.
func LoadDaily(label string) (LocalDaily, error) { return loadDaily(label, false) }

// LoadOldDaily reads the old daily key that a renewal kept for label.
func LoadOldDaily(label string) (LocalDaily, error) { return loadDaily(label, true) }

func loadDaily(label string, old bool) (LocalDaily, error) {
	l := LocalDaily{Label: label, Old: old}
	file := l.Path() + ".enclave"
	b, err := os.ReadFile(file)
	if err != nil {
		return LocalDaily{}, err
	}
	if err := json.Unmarshal(b, &l.Key); err != nil {
		return LocalDaily{}, fmt.Errorf("%s: %w", nimble.Tilde(file), err)
	}
	if err := l.Key.Check(); err != nil {
		return LocalDaily{}, fmt.Errorf("%s: %w", nimble.Tilde(file), err)
	}
	return l, nil
}

// LocalDailies lists this Mac's daily keys by label, each in use one before its old one.
// Files it can't read are left out.
func LocalDailies() []LocalDaily {
	files, _ := filepath.Glob(DailyPath("*") + ".enclave")
	sort.Strings(files)
	var out []LocalDaily
	for _, f := range files {
		name := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), filepath.Base(DailyPath(""))), ".enclave")
		label, old := strings.CutSuffix(name, ".old")
		if strings.Contains(label, ".") { // the new key of a renewal, before its switch
			continue
		}
		if l, err := loadDaily(label, old); err == nil {
			out = append(out, l)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Label < out[j].Label })
	return out
}

// SaveDaily writes a daily key to path (DailyPath, or a temporary name next to it during a
// renewal): its sealed key and handles (mode 600) and its public key line, with comment. An
// existing key is never replaced: its Secure Enclave keys would be lost with the file.
func SaveDaily(path string, k seal.Ed25519HelperKey, comment string) error {
	if err := writeNew(path+".enclave", k); err != nil {
		return err
	}
	return writePublic(path+".pub", seal.Ed25519Type, k.Blob(), comment)
}

// MoveDaily renames the two files of a daily key from one path to another.
func MoveDaily(from, to string) error {
	for _, suffix := range []string{".enclave", ".pub"} {
		if err := os.Rename(from+suffix, to+suffix); err != nil {
			return err
		}
	}
	return nil
}

// SKHandlePath is where the key handle of the P-256 daily key in the Secure Enclave lives,
// the daily key before the sealed Ed25519 key.
func SKHandlePath(label string) string {
	return filepath.Join(nimble.Home(), ".ssh", "id_ecdsa_sk_rk_"+label)
}

// OldDailies are the identity files of the old daily keys of label that this Mac still
// keeps: the sealed key of a renewal, and the P-256 keys of the Secure Enclave (the one
// before the switch to the sealed key, and its own old one).
func OldDailies(label string) []string {
	var out []string
	for _, p := range []string{DailyPath(label) + ".old", SKHandlePath(label), SKHandlePath(label) + ".old"} {
		if nimble.Exists(p + ".pub") {
			out = append(out, p)
		}
	}
	return out
}

// DailyIdentities are the identity files ssh offers for label, in this order: the daily key,
// then the old keys of a handover.
func DailyIdentities(label string) []string {
	return append([]string{DailyPath(label)}, OldDailies(label)...)
}

// DropOldDaily removes the old daily keys of label from this Mac: the sealed key of a
// renewal, and the P-256 keys of the Secure Enclave with their handles (sc_auth
// delete-ctk-identity). Hosts that don't trust the new key yet can then only be reached with
// a YubiKey. It refuses while this Mac has no sealed daily key for label.
func DropOldDaily(label string) error {
	if _, err := LoadDaily(label); err != nil {
		return fmt.Errorf("this Mac has no daily key for %s that nimble can use (%w) — not removing the old one", label, err)
	}
	for _, p := range OldDailies(label) {
		if strings.HasPrefix(filepath.Base(p), filepath.Base(SKHandlePath(""))) {
			if e, ok := SKKey(p); ok {
				if err := nimble.Run("sc_auth", "delete-ctk-identity", "-h", e.Hash); err != nil {
					return err
				}
			}
		}
		for _, suffix := range []string{"", ".enclave", ".pub"} {
			if err := os.Remove(p + suffix); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

// writeNew writes v as JSON to a new file (mode 600). It never replaces a file.
func writeNew(file string, v any) error {
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return errors.New(nimble.Tilde(file) + " exists already — not replaced")
		}
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// writePublic (re)writes a public key line with comment, unless the file already holds this
// key.
func writePublic(file, typ string, blob []byte, comment string) error {
	line := typ + " " + base64.StdEncoding.EncodeToString(blob)
	if cur := Parse(nimble.ReadTrim(file)); cur.ID() == line {
		return nil
	}
	return os.WriteFile(file, []byte(line+" "+comment+"\n"), 0o644)
}
