package sudoconfirm

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/nimblescape/nimble/seal/sshkey"
)

// The key types, the strongest first.
const (
	typeMLDSA87P384    = sshkey.CompositeType      // ML-DSA-87 + ECDSA P-384
	typeMLDSA44Ed25519 = sshkey.MLDSA44Ed25519Type // ML-DSA-44 + Ed25519
	typeEd25519        = "ssh-ed25519"
	typeSKEd25519      = "sk-ssh-ed25519@openssh.com" // Ed25519 on a FIDO2 security key
)

// Types are the key types the program confirms sudo with, the strongest first.
var Types = []string{typeMLDSA87P384, typeMLDSA44Ed25519, typeEd25519, typeSKEd25519}

// maxKeyFile limits the size of a key file: a few keys of a few KiB each.
const maxKeyFile = 256 * 1024

// Key is one sudo key of a user.
type Key struct {
	Type string
	Blob []byte // the SSH wire form of the public key
}

// ReadKeys reads a key file. The file and its folder must belong to root, and no one else
// may write them; the file must not be a symbolic link.
func ReadKeys(file string) ([]Key, error) {
	for _, p := range []string{filepath.Dir(file), file} {
		if err := RootOwned(p); err != nil {
			return nil, err
		}
	}
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxKeyFile {
		return nil, fmt.Errorf("%s: larger than %d bytes", file, maxKeyFile)
	}
	keys, bad := ParseKeys(b)
	if bad > 0 {
		return nil, fmt.Errorf("%s: %d lines are not a plain key of the types %s", file, bad, strings.Join(Types, ", "))
	}
	if len(keys) == 0 {
		return nil, expect("%s: no sudo key", file)
	}
	return keys, nil
}

// RootOwned checks that path is no symbolic link, belongs to root and can be written by
// root only.
func RootOwned(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case !ok:
		return fmt.Errorf("%s: no owner", path)
	case fi.Mode()&os.ModeSymlink != 0:
		return fmt.Errorf("%s: a symbolic link", path)
	case st.Uid != 0:
		return fmt.Errorf("%s: belongs to user ID %d, not root", path, st.Uid)
	case fi.Mode().Perm()&0o022 != 0:
		return fmt.Errorf("%s: others can write it (mode %04o)", path, fi.Mode().Perm())
	}
	return nil
}

// ParseKeys reads the lines of a key file: TYPE BASE64 [COMMENT]. Empty lines and comments
// (#) are skipped. A line with options before the type, of another type, or whose key does
// not decode counts as bad: nimble writes no such line.
func ParseKeys(content []byte) (keys []Key, bad int) {
	for _, line := range strings.Split(string(content), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, err := parseKey(line)
		if err != nil {
			bad++
			continue
		}
		keys = append(keys, k)
	}
	return keys, bad
}

func parseKey(line string) (Key, error) {
	f := strings.Fields(line)
	if len(f) < 2 || !slices.Contains(Types, f[0]) {
		return Key{}, errors.New("not a plain key line")
	}
	blob, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil {
		return Key{}, err
	}
	k := Key{Type: f[0], Blob: blob}
	if err := k.check(); err != nil {
		return Key{}, err
	}
	return k, nil
}

// check parses the blob: its type must be the type of the line, and its parts must be
// valid keys.
func (k Key) check() error {
	switch k.Type {
	case typeMLDSA87P384:
		_, err := sshkey.ParseCompositeKey(k.Blob)
		return err
	case typeMLDSA44Ed25519:
		_, err := sshkey.ParseMLDSA44Ed25519Key(k.Blob)
		return err
	case typeEd25519:
		_, err := parseEd25519(k.Blob)
		return err
	case typeSKEd25519:
		_, _, err := parseSKEd25519(k.Blob)
		return err
	}
	return fmt.Errorf("key type %s", k.Type)
}

// Verify checks the signature blob sig of data by the key. A signature of a FIDO2 security
// key must also say that the user was present: the user touched the key.
func (k Key) Verify(data, sig []byte) error {
	switch k.Type {
	case typeMLDSA87P384:
		pub, err := sshkey.ParseCompositeKey(k.Blob)
		if err != nil {
			return err
		}
		return pub.Verify(data, sig)
	case typeMLDSA44Ed25519:
		pub, err := sshkey.ParseMLDSA44Ed25519Key(k.Blob)
		if err != nil {
			return err
		}
		return pub.Verify(data, sig)
	case typeEd25519:
		pub, err := parseEd25519(k.Blob)
		if err != nil {
			return err
		}
		r := sshkey.NewReader(sig)
		typ, s := r.String(), r.String()
		if !r.Done() || string(typ) != typeEd25519 || len(s) != ed25519.SignatureSize {
			return errors.New("not an " + typeEd25519 + " signature")
		}
		if !ed25519.Verify(pub, data, s) {
			return errors.New("the Ed25519 signature does not verify")
		}
		return nil
	case typeSKEd25519:
		return verifySKEd25519(k.Blob, data, sig)
	}
	return fmt.Errorf("key type %s", k.Type)
}

// parseEd25519 reads an ssh-ed25519 key blob: string type, string key (32 bytes).
func parseEd25519(blob []byte) (ed25519.PublicKey, error) {
	r := sshkey.NewReader(blob)
	typ, pub := r.String(), r.String()
	if !r.Done() || string(typ) != typeEd25519 || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("not an " + typeEd25519 + " public key")
	}
	return ed25519.PublicKey(pub), nil
}

// parseSKEd25519 reads an sk-ssh-ed25519@openssh.com key blob (OpenSSH PROTOCOL.u2f):
// string type, string key (32 bytes), string application.
func parseSKEd25519(blob []byte) (ed25519.PublicKey, []byte, error) {
	r := sshkey.NewReader(blob)
	typ, pub, app := r.String(), r.String(), r.String()
	if !r.Done() || string(typ) != typeSKEd25519 || len(pub) != ed25519.PublicKeySize || len(app) == 0 {
		return nil, nil, errors.New("not an " + typeSKEd25519 + " public key")
	}
	return ed25519.PublicKey(pub), app, nil
}

// flagUserPresent is the flag of a FIDO2 signature that the user touched the key.
const flagUserPresent = 0x01

// verifySKEd25519 checks an sk-ssh-ed25519@openssh.com signature (OpenSSH PROTOCOL.u2f):
// string type, string signature (64 bytes), byte flags, uint32 counter. The key signed
// SHA-256(application) || flags || counter || SHA-256(data). The user-present flag must be
// set.
func verifySKEd25519(blob, data, sig []byte) error {
	pub, app, err := parseSKEd25519(blob)
	if err != nil {
		return err
	}
	r := sshkey.NewReader(sig)
	typ, s, flags, counter := r.String(), r.String(), r.Byte(), r.Uint32()
	if !r.Done() || string(typ) != typeSKEd25519 || len(s) != ed25519.SignatureSize {
		return errors.New("not an " + typeSKEd25519 + " signature")
	}
	if flags&flagUserPresent == 0 {
		return errors.New("the security key signed without a touch (user-present flag not set)")
	}
	appHash := sha256.Sum256(app)
	dataHash := sha256.Sum256(data)
	msg := append(appHash[:], flags)
	msg = binary.BigEndian.AppendUint32(msg, counter)
	msg = append(msg, dataHash[:]...)
	if !ed25519.Verify(pub, msg, s) {
		return errors.New("the Ed25519 signature of the security key does not verify")
	}
	return nil
}
