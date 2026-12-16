package keys

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/nimblescape/nimble/pkg/config"
	"github.com/nimblescape/nimble/pkg/nimble"
	"github.com/nimblescape/nimble/seal"
	"github.com/nimblescape/nimble/seal/sshkey"
)

// A Mac with macOS 26 or later also has a post-quantum key for each daily key label: an
// ssh-mldsa87-p384 key (sshkey.CompositeType), ML-DSA-87 in the Secure Enclave and P-384
// sealed for it, which the enclave helper makes and uses (Touch ID for every signature).
//
//	~/.ssh/id_mldsa87_p384_<label>.pub      the public key, ssh's IdentityFile
//	~/.ssh/id_mldsa87_p384_<label>.enclave  the Secure Enclave handles (seal.HelperKey)
//	keys/pq/<mac>-<label>.pub               in the inventory, next to the daily key
//
// There is no private key file: nimble agent lists the key and signs with it. The handles
// work only in this Mac's Secure Enclave, and the key is lost with the file.
//
// OpenSSH has the type only in its development branch for now. Every host authorizes the
// key anyway: an sshd that doesn't know the type skips the line without a word. ssh offers
// the key first wherever the workstation's ssh knows the type: a host whose sshd knows it
// takes it, any other one refuses it, and ssh goes on with the daily key. So the key is in
// use on each login where both ends know the type, with nothing to switch on.

// KindPQ is the inventory folder of the post-quantum keys.
const KindPQ = "pq"

// PQPath is where this Mac's post-quantum key for label lives (without .pub or .enclave).
func PQPath(label string) string {
	return filepath.Join(nimble.Home(), ".ssh", "id_mldsa87_p384_"+label)
}

// postQuantumKinds are the inventory folders of the post-quantum keys, each with the one key
// type it holds, and whether its keys belong to a Mac label (else to a YubiKey backup).
var postQuantumKinds = map[string]struct {
	typ string
	mac bool
}{
	KindPQ:             {sshkey.CompositeType, true},
	KindMLDSA44:        {sshkey.MLDSA44Ed25519Type, true},
	KindYubiKeyPQ:      {sshkey.CompositeType, false},
	KindYubiKeyMLDSA44: {sshkey.MLDSA44Ed25519Type, false},
}

// PostQuantum returns the post-quantum keys (ssh-mldsa87-p384 and ssh-mldsa44-ed25519) of the
// domain's label, from every Mac, and those of the YubiKey backups, which every domain
// trusts. A file whose key is not of its folder's type is left out. They are not in Trusted:
// they authorize the login and sudo (harden.SudoKeys), but they are never the last key of a
// domain.
func PostQuantum(d config.Domain) []Public {
	var out []Public
	for _, k := range Repo() {
		if pk, ok := postQuantumKinds[k.Kind]; ok && k.Type == pk.typ && (!pk.mac || k.Label == d.Label) {
			out = append(out, k)
		}
	}
	return out
}

// Accepts reports whether OpenSSH accepts keys of type typ, from the output of sshd -T or
// ssh -G: its line "pubkeyacceptedalgorithms a,b,…" names the type.
func Accepts(out, typ string) bool {
	for _, l := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), " ")
		if !ok || !strings.EqualFold(k, "pubkeyacceptedalgorithms") {
			continue
		}
		for _, a := range strings.Split(strings.TrimSpace(v), ",") {
			if a == typ {
				return true
			}
		}
	}
	return false
}

// LocalPQ is one of this Mac's post-quantum keys: the one in use, or the old one that a
// renewal keeps until every host has the new one (nimble key enclave renew).
type LocalPQ struct {
	Label string
	Old   bool
	Key   seal.HelperKey
}

// Path is the key's file path without .pub or .enclave.
func (l LocalPQ) Path() string { return oldPath(PQPath(l.Label), l.Old) }

// Blob is the key's ssh public key blob.
func (l LocalPQ) Blob() []byte { return l.Key.Public().Blob() }

// LoadPQ reads this Mac's post-quantum key for label. An error that matches os.ErrNotExist
// means there is none.
func LoadPQ(label string) (LocalPQ, error) { return loadPQ(label, false) }

func loadPQ(label string, old bool) (LocalPQ, error) {
	l := LocalPQ{Label: label, Old: old}
	file := l.Path() + ".enclave"
	b, err := os.ReadFile(file)
	if err != nil {
		return LocalPQ{}, err
	}
	if err := json.Unmarshal(b, &l.Key); err != nil {
		return LocalPQ{}, fmt.Errorf("%s: %w", nimble.Tilde(file), err)
	}
	if _, err := sshkey.ParseCompositeKey(l.Blob()); err != nil {
		return LocalPQ{}, fmt.Errorf("%s: %w", nimble.Tilde(file), err)
	}
	if err := l.Key.Check(); err != nil {
		return LocalPQ{}, fmt.Errorf("%s: %w", nimble.Tilde(file), err)
	}
	return l, nil
}

// LocalPQs lists this Mac's post-quantum keys by label, each in use one before its old one.
// Files it can't read are left out.
func LocalPQs() []LocalPQ {
	var out []LocalPQ
	for _, f := range localLabels(PQPath("")) {
		if l, err := loadPQ(f.label, f.old); err == nil {
			out = append(out, l)
		}
	}
	return out
}

// SavePQ writes this Mac's post-quantum key for label: its handles (mode 600) and its public
// key line, with comment. An existing key is never replaced: its Secure Enclave key would be
// lost with its handle.
func SavePQ(label string, k seal.HelperKey, comment string) error {
	if err := writeNew(PQPath(label)+".enclave", k); err != nil {
		return err
	}
	return WritePQPublic(LocalPQ{Label: label, Key: k}, comment)
}

// WritePQPublic (re)writes the public key line of a local post-quantum key, unless the file
// already holds this key.
func WritePQPublic(l LocalPQ, comment string) error {
	return writePublic(l.Path()+".pub", sshkey.CompositeType, l.Blob(), comment)
}
