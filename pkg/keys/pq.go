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

	"github.com/nimblescape/nimble/pkg/config"
	"github.com/nimblescape/nimble/pkg/nimble"
	"github.com/nimblescape/nimble/seal"
)

// A Mac with macOS 26 or later also has a post-quantum key for each daily key label: an
// ssh-mldsa87-p384 key (seal.CompositeType), ML-DSA-87 in the Secure Enclave and P-384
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

// PostQuantum returns the post-quantum keys of the domain's label, from every Mac. They are
// not in Trusted: they authorize only the login, they are never the last key of a domain,
// and pam_rssh (sudo) doesn't get them.
func PostQuantum(d config.Domain) []Public {
	var out []Public
	for _, k := range Repo() {
		if k.Kind == KindPQ && k.Label == d.Label && k.Type == seal.CompositeType {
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

// LocalPQ is one of this Mac's post-quantum keys.
type LocalPQ struct {
	Label string
	Key   seal.HelperKey
}

// Blob is the key's ssh public key blob.
func (l LocalPQ) Blob() []byte { return l.Key.Public().Blob() }

// LoadPQ reads this Mac's post-quantum key for label. An error that matches os.ErrNotExist
// means there is none.
func LoadPQ(label string) (LocalPQ, error) {
	b, err := os.ReadFile(PQPath(label) + ".enclave")
	if err != nil {
		return LocalPQ{}, err
	}
	var k seal.HelperKey
	if err := json.Unmarshal(b, &k); err != nil {
		return LocalPQ{}, fmt.Errorf("%s: %w", nimble.Tilde(PQPath(label)+".enclave"), err)
	}
	if _, err := seal.ParseCompositeKey(k.Public().Blob()); err != nil {
		return LocalPQ{}, fmt.Errorf("%s: %w", nimble.Tilde(PQPath(label)+".enclave"), err)
	}
	if err := k.Check(); err != nil {
		return LocalPQ{}, fmt.Errorf("%s: %w", nimble.Tilde(PQPath(label)+".enclave"), err)
	}
	return LocalPQ{Label: label, Key: k}, nil
}

// LocalPQs lists this Mac's post-quantum keys, by label. Files it can't read are left out.
func LocalPQs() []LocalPQ {
	files, _ := filepath.Glob(PQPath("*") + ".enclave")
	sort.Strings(files)
	var out []LocalPQ
	for _, f := range files {
		label := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), filepath.Base(PQPath(""))), ".enclave")
		if l, err := LoadPQ(label); err == nil {
			out = append(out, l)
		}
	}
	return out
}

// SavePQ writes this Mac's post-quantum key for label: its handles (mode 600) and its public
// key line, with comment. An existing key is never replaced: its Secure Enclave key would be
// lost with its handle.
func SavePQ(label string, k seal.HelperKey, comment string) error {
	path := PQPath(label)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(k, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path+".enclave", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return errors.New(nimble.Tilde(path+".enclave") + " exists already — not replaced")
		}
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return WritePQPublic(LocalPQ{Label: label, Key: k}, comment)
}

// WritePQPublic (re)writes the public key line of a local post-quantum key, unless the file
// already holds this key.
func WritePQPublic(l LocalPQ, comment string) error {
	line := seal.CompositeType + " " + base64.StdEncoding.EncodeToString(l.Blob())
	pub := PQPath(l.Label) + ".pub"
	if cur := Parse(nimble.ReadTrim(pub)); cur.ID() == line {
		return nil
	}
	return os.WriteFile(pub, []byte(line+" "+comment+"\n"), 0o644)
}
