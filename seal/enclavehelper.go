package seal

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/nimblescape/nimble/seal/sshkey"
)

// The enclave helper keeps the post-quantum keys of a Mac: the ssh keys (sshkey.CompositeType) and
// the sealing keys of nimble token (ML-KEM-1024 + P-384). CryptoKit has the Secure Enclave
// keys for ML-DSA and ML-KEM only in Swift, so the helper is a small Swift program,
// helper/main.swift, which describes its requests. nimble compiles it on the Mac with swiftc
// from the Xcode Command Line Tools and signs it ad hoc: no developer account. One run
// answers one request; a signature or a decapsulation asks for Touch ID once, for both keys.

//go:embed helper/main.swift
var helperSource []byte

// HelperName is the file name of the compiled helper.
const HelperName = "nimble-enclave"

// Helper runs the compiled enclave helper at Path.
type Helper struct{ Path string }

// HelperDir is the folder in dir for the helper of this source: a new source builds anew.
func HelperDir(dir string) string {
	sum := sha256.Sum256(helperSource)
	return filepath.Join(dir, hex.EncodeToString(sum[:6]))
}

// BuildHelper returns the helper in HelperDir(dir), and compiles it there first when it
// isn't there. Only on a Mac with the Xcode Command Line Tools.
func BuildHelper(dir string) (Helper, error) {
	return buildHelper(HelperDir(dir), helperSource)
}

func buildHelper(dir string, source []byte) (Helper, error) {
	h := Helper{Path: filepath.Join(dir, HelperName)}
	if _, err := os.Stat(h.Path); err == nil {
		return h, nil
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return Helper{}, err
	}
	tmp, err := os.MkdirTemp(filepath.Dir(dir), ".build-")
	if err != nil {
		return Helper{}, err
	}
	defer os.RemoveAll(tmp)
	src := filepath.Join(tmp, "main.swift")
	if err := os.WriteFile(src, source, 0o600); err != nil {
		return Helper{}, err
	}
	bin := filepath.Join(tmp, HelperName)
	for _, args := range [][]string{
		{"xcrun", "swiftc", "-O", "-o", bin, src},
		{"codesign", "--force", "--sign", "-", bin}, // ad hoc
	} {
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			return Helper{}, fmt.Errorf("%s: %v\n%s", strings.Join(args[:2], " "), err, bytes.TrimSpace(out))
		}
	}
	if err := os.Remove(src); err != nil {
		return Helper{}, err
	}
	if err := os.Rename(tmp, dir); err != nil {
		if _, statErr := os.Stat(h.Path); statErr == nil {
			return h, nil // another nimble built it meanwhile
		}
		return Helper{}, err
	}
	return h, nil
}

// SealedP384Size is the size of a sealed P-384 key: ML-KEM-1024 ciphertext, ephemeral P-256
// point, AES-GCM nonce, the 48-byte scalar and the AES-GCM tag (helper/main.swift).
const SealedP384Size = mlkem.CiphertextSize1024 + 65 + 12 + sshkey.P384ScalarSize + 16

// ErrOldHelperKey is the error for a key whose P-384 key an older nimble sealed for a P-256
// key of the Secure Enclave alone. The helper opens only the seal of ML-KEM-1024 + ECC.
var ErrOldHelperKey = errors.New("an older nimble made this key: its P-384 key is not sealed with ML-KEM-1024 + ECC — make the key again")

func checkSealed(sealerKEMKey, sealed []byte) error {
	if len(sealerKEMKey) == 0 || len(sealed) != SealedP384Size {
		return ErrOldHelperKey
	}
	return nil
}

// AccessCurrentSet marks a key that the enclave helper made for the fingers that were
// enrolled in Touch ID at that time (.biometryCurrentSet in helper/main.swift): when a finger
// is added or removed, the Secure Enclave refuses the key for good. The helper that this
// nimble builds makes only such keys.
const AccessCurrentSet = "biometryCurrentSet"

// KeyAccess records in a key file which fingers open the key: AccessCurrentSet, or empty for
// a key that an older nimble made for any enrolled finger, also for a finger added later
// (.biometryAny).
type KeyAccess struct {
	Access string `json:"access,omitempty"`
}

// AnyFinger reports whether an older nimble made the key for any enrolled finger. nimble key
// enclave renew and nimble token key enclave renew replace such a key.
func (a KeyAccess) AnyFinger() bool { return a.Access != AccessCurrentSet }

// currentSet is the mark of a key that the helper of this nimble made.
var currentSet = KeyAccess{Access: AccessCurrentSet}

// HelperKey is a post-quantum ssh key of a Mac, as the enclave helper makes it. MLDSAKey,
// SealerKey (P-256) and SealerKEMKey (ML-KEM-1024) are the Secure Enclave's encrypted handles
// of its keys and work only on that Mac. SealedP384 opens only with both sealer keys. The
// file that holds it stays on the Mac.
type HelperKey struct {
	MLDSAKey     []byte `json:"mldsaKey"`
	MLDSAPublic  []byte `json:"mldsaPublic"`
	SealerKey    []byte `json:"sealerKey"`
	SealerKEMKey []byte `json:"sealerKemKey"`
	SealedP384   []byte `json:"sealedP384"`
	P384Public   []byte `json:"p384Public"`
	KeyAccess
}

// Check reports ErrOldHelperKey for a key of an older nimble, which the helper can't use.
func (k HelperKey) Check() error { return checkSealed(k.SealerKEMKey, k.SealedP384) }

// Public is the key's public part.
func (k HelperKey) Public() sshkey.CompositeKey {
	return sshkey.CompositeKey{MLDSA: k.MLDSAPublic, P384: k.P384Public}
}

// Create makes a new key: an ML-DSA-87 key and the two sealer keys (ML-KEM-1024 and P-256) in
// the Secure Enclave, and a P-384 key sealed for both sealer keys. No Touch ID.
func (h Helper) Create() (HelperKey, error) {
	var k HelperKey
	if err := h.run(map[string]any{"op": "create"}, &k, time.Minute); err != nil {
		return HelperKey{}, err
	}
	if _, err := sshkey.ParseCompositeKey(k.Public().Blob()); err != nil {
		return HelperKey{}, fmt.Errorf("the helper made a key nimble can't use: %w", err)
	}
	if err := k.Check(); err != nil {
		return HelperKey{}, errors.New("the helper made a key nimble can't use: the sealed P-384 key has the wrong form")
	}
	k.KeyAccess = currentSet
	return k, nil
}

// Sign returns the ssh signature blob of data. Touch ID asks once, with reason as the text
// of its dialog. nimble checks the signature before it returns it.
func (h Helper) Sign(k HelperKey, data []byte, reason string) ([]byte, error) {
	if err := k.Check(); err != nil {
		return nil, err
	}
	req := map[string]any{
		"op": "sign", "reason": reason,
		"mldsaKey": k.MLDSAKey, "mldsaPublic": k.MLDSAPublic,
		"sealerKey": k.SealerKey, "sealerKemKey": k.SealerKEMKey,
		"sealedP384": k.SealedP384, "p384Public": k.P384Public,
		"message": sshkey.CompositeMessage(data), "context": []byte(sshkey.CompositeLabel),
	}
	var answer struct {
		MLDSA []byte `json:"mldsaSignature"`
		P384  []byte `json:"p384Signature"`
	}
	if err := h.run(req, &answer, 3*time.Minute); err != nil { // Touch ID waits for the user
		return nil, err
	}
	sig, err := sshkey.CompositeSignature(answer.MLDSA, answer.P384)
	if err != nil {
		return nil, err
	}
	if err := k.Public().Verify(data, sig); err != nil {
		return nil, fmt.Errorf("the helper's signature does not verify: %w", err)
	}
	return sig, nil
}

// SignUnseal signs message with the ML-DSA-87 key of k in the Secure Enclave, with context,
// and opens the sealed P-384 key of k for a caller that makes the P-384 signature itself.
// Touch ID asks once, with reason as the text of its dialog. nimble checks the ML-DSA-87
// signature against MLDSAPublic and the P-384 key against P384Public before it returns them.
// The caller uses the P-384 key for one signature and then drops it.
func (h Helper) SignUnseal(k HelperKey, message, context []byte, reason string) (mldsaSignature []byte, p384 *ecdsa.PrivateKey, err error) {
	pq, _, err := k.Public().Keys()
	if err != nil {
		return nil, nil, err
	}
	if err := k.Check(); err != nil {
		return nil, nil, err
	}
	req := map[string]any{
		"op": "sign-unseal", "reason": reason,
		"mldsaKey": k.MLDSAKey, "mldsaPublic": k.MLDSAPublic,
		"sealerKey": k.SealerKey, "sealerKemKey": k.SealerKEMKey,
		"sealedP384": k.SealedP384, "p384Public": k.P384Public,
		"message": present(message), "context": present(context),
	}
	var answer struct {
		MLDSA []byte `json:"mldsaSignature"`
		P384  []byte `json:"p384Key"`
	}
	defer func() { clear(answer.P384) }()
	if err := h.run(req, &answer, 3*time.Minute); err != nil { // Touch ID waits for the user
		return nil, nil, err
	}
	if err := mldsa.Verify(pq, message, answer.MLDSA, &mldsa.Options{Context: string(context)}); err != nil {
		return nil, nil, errors.New("the helper's ML-DSA-87 signature does not verify")
	}
	if len(answer.P384) != sshkey.P384ScalarSize {
		return nil, nil, errors.New("the helper's P-384 key has the wrong length")
	}
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), answer.P384)
	if err != nil {
		return nil, nil, fmt.Errorf("the helper's P-384 key: %w", err)
	}
	if public, err := key.PublicKey.Bytes(); err != nil || !bytes.Equal(public, k.P384Public) {
		return nil, nil, errors.New("the helper's P-384 key does not match the public key")
	}
	return answer.MLDSA, key, nil
}

// present is b, or an empty slice for nil: JSON writes nil as null, which the helper refuses.
func present(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

// EnclaveSealKey is the sealing key of a Mac, as the enclave helper makes it: an ML-KEM-1024
// key in the Secure Enclave and a P-384 key sealed for the two sealer keys of the Secure
// Enclave, ML-KEM-1024 and P-256. KEMKey, SealerKey and SealerKEMKey are the Secure Enclave's
// encrypted handles of its keys and work only on that Mac. ID names the key's file on the
// Mac (see LocalKeysDir) and is the Handle of its recipient.
type EnclaveSealKey struct {
	ID           []byte `json:"id"`
	KEMKey       []byte `json:"kemKey"`
	KEMPublic    []byte `json:"kemPublic"`
	SealerKey    []byte `json:"sealerKey"`
	SealerKEMKey []byte `json:"sealerKemKey"`
	SealedP384   []byte `json:"sealedP384"`
	P384Public   []byte `json:"p384Public"`
	KeyAccess
}

// Public is the key's public part: the public key of its recipient.
func (k EnclaveSealKey) Public() []byte {
	return append(append([]byte(nil), k.KEMPublic...), k.P384Public...)
}

// CreateSealKey makes a new sealing key: an ML-KEM-1024 key and the two sealer keys
// (ML-KEM-1024 and P-256) in the Secure Enclave, and a P-384 key sealed for both sealer keys.
// No Touch ID.
func (h Helper) CreateSealKey() (EnclaveSealKey, error) {
	var k EnclaveSealKey
	if err := h.run(map[string]any{"op": "create-seal"}, &k, time.Minute); err != nil {
		return EnclaveSealKey{}, err
	}
	if _, err := sealKEM.NewPublicKey(k.Public()); err != nil {
		return EnclaveSealKey{}, fmt.Errorf("the helper made a key nimble can't use: %w", err)
	}
	if err := checkSealed(k.SealerKEMKey, k.SealedP384); err != nil {
		return EnclaveSealKey{}, errors.New("the helper made a key nimble can't use: the sealed P-384 key has the wrong form")
	}
	k.KeyAccess = currentSet
	return k, nil
}

// Decapsulate returns the two shared secrets of enc for k: ML-KEM-1024 in the Secure Enclave
// and the P-384 key agreement. Touch ID asks once, with reason as the text of its dialog.
func (h Helper) Decapsulate(k EnclaveSealKey, enc []byte, reason string) (pq, t []byte, err error) {
	if len(enc) != EncSize {
		return nil, nil, errors.New("wrong length of the encapsulated key")
	}
	if err := checkSealed(k.SealerKEMKey, k.SealedP384); err != nil {
		return nil, nil, err
	}
	ct, peer := enc[:len(enc)-sshkey.P384PointSize], enc[len(enc)-sshkey.P384PointSize:]
	if _, err := ecdh.P384().NewPublicKey(peer); err != nil { // checked here, not only by the helper
		return nil, nil, err
	}
	req := map[string]any{
		"op": "decapsulate", "reason": reason,
		"kemKey": k.KEMKey, "kemPublic": k.KEMPublic,
		"sealerKey": k.SealerKey, "sealerKemKey": k.SealerKEMKey,
		"sealedP384": k.SealedP384, "p384Public": k.P384Public,
		"ciphertext": ct, "peer": peer,
	}
	var answer struct {
		KEM  []byte `json:"kemShared"`
		P384 []byte `json:"p384Shared"`
	}
	if err := h.run(req, &answer, 3*time.Minute); err != nil { // Touch ID waits for the user
		return nil, nil, err
	}
	return answer.KEM, answer.P384, nil
}

// run sends one request and reads its answer.
func (h Helper) run(req, answer any, timeout time.Duration) error {
	in, err := json.Marshal(req)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, h.Path)
	cmd.Stdin = bytes.NewReader(in)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, runErr := cmd.Output()
	var failure struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(out, &failure) == nil && failure.Error != "" {
		return errors.New("the enclave helper: " + failure.Error)
	}
	if runErr != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return fmt.Errorf("the enclave helper: %v: %s", runErr, msg)
		}
		return fmt.Errorf("the enclave helper: %w", runErr)
	}
	dec := json.NewDecoder(bytes.NewReader(out))
	dec.DisallowUnknownFields()
	if err := dec.Decode(answer); err != nil {
		return fmt.Errorf("the enclave helper sent a malformed answer: %w", err)
	}
	return nil
}

// CheckHelper checks the enclave helper on this Mac. It builds the helper in dir, makes a
// throwaway key and signs with it (Touch ID). Then a second build of the helper, a binary
// with another code signature, signs with the same key (Touch ID again): if it can, the keys
// are not bound to the binary that made them, and a new nimble release keeps them. log gets
// one line for each step. Nothing is kept: a Secure Enclave key of CryptoKit lives only in
// its handle.
func CheckHelper(dir string, log func(string)) error {
	h, err := BuildHelper(dir)
	if err != nil {
		return err
	}
	log("helper: " + h.Path)
	k, err := h.Create()
	if err != nil {
		return err
	}
	log("made a throwaway " + sshkey.CompositeType + " key: ML-DSA-87 in the Secure Enclave, P-384 sealed for it")
	data := []byte("nimble key pq-check")
	if _, err := h.Sign(k, data, "check nimble's post-quantum ssh key (1 of 2)"); err != nil {
		return err
	}
	log("signed with both parts after one Touch ID, and the signature verifies")
	other := filepath.Join(dir, "check")
	_ = os.RemoveAll(other)
	defer os.RemoveAll(other)
	h2, err := buildHelper(other, append(bytes.Clone(helperSource), "\n// a second build, for nimble key pq-check\n"...))
	if err != nil {
		return err
	}
	if _, err := h2.Sign(k, data, "check nimble's post-quantum ssh key (2 of 2)"); err != nil {
		return fmt.Errorf("a second build of the helper can't use the key, so a key is bound to the binary that made it: %w", err)
	}
	log("a second build of the helper signed with the same key: a key is not bound to the binary")
	return nil
}
