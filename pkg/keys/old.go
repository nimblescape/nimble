package keys

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/nimblescape/nimble/pkg/nimble"
)

// A renewal (nimble key enclave renew) makes new keys for a label and keeps the old ones on
// this Mac until every host has the new ones: the files of an old key have .old before .pub
// and .enclave. ssh offers each old key after its new one, and nimble agent signs with both.
// Once every managed host of the domain has had nimble update, DropOldKeys removes the old
// keys (or nimble key enclave retire, earlier).

// oldPath is path, or for old the path of the old key that a renewal keeps.
func oldPath(path string, old bool) string {
	if old {
		return path + ".old"
	}
	return path
}

// localLabel is a key file of this Mac that localLabels found.
type localLabel struct {
	label string
	old   bool
}

// localLabels finds the key files prefix<label>.enclave and prefix<label>.old.enclave, sorted
// by label, each key in use before its old one. A name with another dot is left out: the new
// key of a renewal before its switch.
func localLabels(prefix string) []localLabel {
	files, _ := filepath.Glob(prefix + "*.enclave")
	var out []localLabel
	for _, f := range files {
		name := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), filepath.Base(prefix)), ".enclave")
		label, old := strings.CutSuffix(name, ".old")
		if label == "" || strings.Contains(label, ".") {
			continue
		}
		out = append(out, localLabel{label: label, old: old})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].label != out[j].label {
			return out[i].label < out[j].label
		}
		return !out[i].old && out[j].old
	})
	return out
}

// MoveKey renames the two files of a key of this Mac, .enclave and .pub, from one path to
// another: a renewal moves the key in use to its old path.
func MoveKey(from, to string) error {
	for _, suffix := range []string{".enclave", ".pub"} {
		if err := os.Rename(from+suffix, to+suffix); err != nil {
			return err
		}
	}
	return nil
}

// OldPostQuantum are the paths of the old post-quantum keys of label that a renewal keeps on
// this Mac (without .pub or .enclave): ssh-mldsa87-p384, then ssh-mldsa44-ed25519.
func OldPostQuantum(label string) []string {
	var out []string
	for _, p := range []string{PQPath(label) + ".old", MLDSA44Path(label) + ".old"} {
		if nimble.Exists(p+".pub") || nimble.Exists(p+".enclave") {
			out = append(out, p)
		}
	}
	return out
}

// OldKeys are the paths of all old keys of label that this Mac keeps for a handover: the old
// daily keys (OldDailies), then the old post-quantum keys (OldPostQuantum).
func OldKeys(label string) []string {
	return append(OldDailies(label), OldPostQuantum(label)...)
}

// AnyFinger are the paths of the keys of label in use on this Mac that an older nimble made
// for any enrolled finger, also for one added later (seal.KeyAccess): nimble key enclave renew
// replaces them with keys for the fingers enrolled now.
func AnyFinger(label string) []string {
	var out []string
	if l, err := LoadDaily(label); err == nil && l.Key.AnyFinger() {
		out = append(out, l.Path())
	}
	if l, err := LoadPQ(label); err == nil && l.Key.AnyFinger() {
		out = append(out, l.Path())
	}
	if l, err := LoadMLDSA44(label); err == nil && l.Key.AnyFinger() {
		out = append(out, l.Path())
	}
	return out
}

// DropOldKeys removes the old keys of label from this Mac (OldKeys): the sealed keys of a
// renewal, and the P-256 keys of the Secure Enclave with their handles (sc_auth
// delete-ctk-identity). Hosts that don't trust the new keys yet can then only be reached with
// a YubiKey. It refuses while this Mac has no sealed daily key for label.
func DropOldKeys(label string) error {
	if _, err := LoadDaily(label); err != nil {
		return fmt.Errorf("this Mac has no daily key for %s that nimble can use (%w) — not removing the old one", label, err)
	}
	for _, p := range OldKeys(label) {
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
