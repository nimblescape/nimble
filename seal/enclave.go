package seal

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// The sealing key of a Mac is an EnclaveSealKey: ML-KEM-1024 in its Secure Enclave and a
// P-384 key sealed with ML-KEM-1024 + ECC in the Secure Enclave, made and used by the enclave
// helper. Its file stays on the Mac: LocalKeysDir()/<hex ID>.enclave, mode 600.

// HelperFolder, if set, is the folder that holds the compiled enclave helper (see
// BuildHelper). nimble sets it.
var HelperFolder func() string

// EnclaveHelper returns the enclave helper, compiled first when it isn't there yet.
func EnclaveHelper() (Helper, error) {
	if HelperFolder == nil {
		return Helper{}, errors.New("no folder for the enclave helper")
	}
	return BuildHelper(HelperFolder())
}

// EnclaveSupported reports whether this machine can have a sealing key in its Secure Enclave:
// a Mac with macOS 26 or later, which has the Secure Enclave keys for ML-KEM. The enclave
// helper also needs the Xcode Command Line Tools: BuildHelper says so when they are missing.
func EnclaveSupported() error {
	if runtime.GOOS != "darwin" {
		return errors.New("a Secure Enclave key needs a Mac")
	}
	if v := MacOSMajor(); v < 26 {
		return fmt.Errorf("a post-quantum key in the Secure Enclave needs macOS 26 or later (this Mac: %d)", v)
	}
	return nil
}

// MacOSMajor is the major version of macOS (sw_vers), 0 elsewhere.
func MacOSMajor() int {
	if runtime.GOOS != "darwin" {
		return 0
	}
	out, err := exec.Command("sw_vers", "-productVersion").Output()
	if err != nil {
		return 0
	}
	v, _, _ := strings.Cut(strings.TrimSpace(string(out)), ".")
	n, _ := strconv.Atoi(v)
	return n
}

// LocalKeysDir is the folder of the private key files of this machine:
// $XDG_CONFIG_HOME/nimble/keys, else ~/.config/nimble/keys.
func LocalKeysDir() string { return filepath.Join(filepath.Dir(LocalDir()), "keys") }

func enclaveKeyPath(id []byte) string {
	return filepath.Join(LocalKeysDir(), hex.EncodeToString(id)+".enclave")
}

// NewEnclaveKey makes a new sealing key in the Secure Enclave of this Mac with the enclave
// helper, keeps its file and returns its recipient, named name. No Touch ID.
func NewEnclaveKey(name string) (Recipient, error) {
	if err := EnclaveSupported(); err != nil {
		return Recipient{}, err
	}
	h, err := EnclaveHelper()
	if err != nil {
		return Recipient{}, err
	}
	k, err := h.CreateSealKey()
	if err != nil {
		return Recipient{}, err
	}
	k.ID = make([]byte, 16)
	if _, err := rand.Read(k.ID); err != nil {
		return Recipient{}, err
	}
	data, err := json.Marshal(k)
	if err != nil {
		return Recipient{}, err
	}
	if err := os.MkdirAll(LocalKeysDir(), 0o700); err != nil {
		return Recipient{}, err
	}
	f, err := os.OpenFile(enclaveKeyPath(k.ID), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return Recipient{}, err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return Recipient{}, err
	}
	if err := f.Close(); err != nil {
		return Recipient{}, err
	}
	r := k.Recipient(name)
	return r, checkRecipient(r)
}

// Recipient is the recipient of this key, named name.
func (k EnclaveSealKey) Recipient(name string) Recipient {
	return Recipient{Name: name, Kind: KindEnclave, Public: k.Public(), Handle: k.ID}
}

// EnclaveKeys lists the sealing keys of this Mac (none elsewhere). It needs no Touch ID. A
// file that can't be read is left out.
func EnclaveKeys() []EnclaveSealKey {
	if runtime.GOOS != "darwin" {
		return nil
	}
	paths, _ := filepath.Glob(filepath.Join(LocalKeysDir(), "*.enclave"))
	var out []EnclaveSealKey
	for _, p := range paths {
		if k, err := loadEnclaveKey(p); err == nil {
			out = append(out, k)
		}
	}
	return out
}

func loadEnclaveKey(path string) (EnclaveSealKey, error) {
	data, err := readLimited(path)
	if err != nil {
		return EnclaveSealKey{}, err
	}
	var k EnclaveSealKey
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&k); err != nil {
		return EnclaveSealKey{}, fmt.Errorf("%s: %w", path, err)
	}
	if filepath.Base(path) != hex.EncodeToString(k.ID)+".enclave" {
		return EnclaveSealKey{}, fmt.Errorf("%s: the file name is not the key's ID", path)
	}
	if _, err := sealKEM.NewPublicKey(k.Public()); err != nil {
		return EnclaveSealKey{}, fmt.Errorf("%s: %w", path, err)
	}
	if err := checkSealed(k.SealerKEMKey, k.SealedP384); err != nil {
		return EnclaveSealKey{}, fmt.Errorf("%s: %w", path, err)
	}
	return k, nil
}

// HasEnclaveKey reports whether the sealing key of r is in the Secure Enclave of this Mac.
func HasEnclaveKey(r Recipient) bool {
	_, ok := enclaveKeyOf(r)
	return ok
}

// OldEnclaveKey reports whether this machine has the file of r's sealing key, made by an
// older nimble (ErrOldHelperKey). The helper can't use such a key: it has to be made again.
func OldEnclaveKey(r Recipient) bool {
	if r.Kind != KindEnclave || len(r.Handle) != 16 {
		return false
	}
	_, err := loadEnclaveKey(enclaveKeyPath(r.Handle))
	return errors.Is(err, ErrOldHelperKey)
}

// RemoveOldEnclaveKey deletes the file of r's sealing key on this machine when an older
// nimble made it: the helper can't open anything with it. A key file that works stays, since
// tokens sealed for it open with it until nimble token reseal. It returns the deleted path.
func RemoveOldEnclaveKey(r Recipient) (string, error) {
	if !OldEnclaveKey(r) {
		return "", nil
	}
	path := enclaveKeyPath(r.Handle)
	return path, os.Remove(path)
}

// RemoveEnclaveKey deletes the file of r's sealing key on this Mac. The key in the Secure
// Enclave is lost with its file, so what is sealed only for r opens no more. nimble token key
// enclave renew removes the old key once every token is sealed for the new one. It returns
// the deleted path.
func RemoveEnclaveKey(r Recipient) (string, error) {
	if _, ok := enclaveKeyOf(r); !ok {
		return "", ErrNoKey
	}
	path := enclaveKeyPath(r.Handle)
	return path, os.Remove(path)
}

// enclaveKeyOf finds the key file of recipient r on this Mac.
func enclaveKeyOf(r Recipient) (EnclaveSealKey, bool) {
	if r.Kind != KindEnclave || runtime.GOOS != "darwin" || len(r.Handle) != 16 {
		return EnclaveSealKey{}, false
	}
	k, err := loadEnclaveKey(enclaveKeyPath(r.Handle))
	if err != nil || !bytes.Equal(k.Public(), r.Public) {
		return EnclaveSealKey{}, false
	}
	return k, true
}

// enclaveOpener opens stanzas with the sealing key in the Secure Enclave of this Mac.
type enclaveOpener struct{}

func (o *enclaveOpener) name() string { return "the Secure Enclave of this Mac" }

func (o *enclaveOpener) has(r Recipient) bool { return HasEnclaveKey(r) }

func (o *enclaveOpener) kek(r Recipient, enc []byte, prompt string) ([]byte, error) {
	k, ok := enclaveKeyOf(r)
	if !ok {
		return nil, ErrNoKey
	}
	h, err := EnclaveHelper()
	if err != nil {
		return nil, err
	}
	pq, t, err := h.Decapsulate(k, enc, prompt)
	if err != nil {
		return nil, err
	}
	defer clear(pq)
	defer clear(t)
	priv, err := knownKey(r.Public, enc, pq, t)
	if err != nil {
		return nil, err
	}
	return kekFor(priv, enc)
}

func (o *enclaveOpener) offers() []agentKey {
	var out []agentKey
	for _, k := range EnclaveKeys() {
		out = append(out, agentKey{kind: KindEnclave, public: k.Public()})
	}
	return out
}
