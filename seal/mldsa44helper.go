package seal

import (
	"crypto/mlkem"
	"errors"
	"fmt"
	"time"

	"github.com/nimblescape/nimble/seal/sshkey"
)

// The ssh-mldsa44-ed25519 key of a Mac (mldsa44.go): nimble makes it, the enclave helper seals
// it in the Secure Enclave in the same way as the daily Ed25519 key, with ML-KEM-1024 + P-256,
// two keys of the Secure Enclave. For a signature, the helper opens the key after one Touch
// ID, and Go signs with it and clears it.

// SealedMLDSA44Ed25519Size is the size of a sealed ssh-mldsa44-ed25519 key: ML-KEM-1024
// ciphertext, ephemeral P-256 point, AES-GCM nonce, the 64-byte key and the AES-GCM tag
// (helper/main.swift).
const SealedMLDSA44Ed25519Size = mlkem.CiphertextSize1024 + 65 + 12 + MLDSA44Ed25519KeySize + 16

// MLDSA44Ed25519HelperKey is an ssh-mldsa44-ed25519 key of a Mac, sealed by the enclave helper.
// SealerKey (P-256) and SealerKEMKey (ML-KEM-1024) are the Secure Enclave's encrypted handles
// of its keys and work only on that Mac. Sealed opens only with both. The file that holds it
// stays on the Mac.
type MLDSA44Ed25519HelperKey struct {
	SealerKey    []byte `json:"sealerKey"`
	SealerKEMKey []byte `json:"sealerKemKey"`
	Sealed       []byte `json:"sealedMldsa44Ed25519"`
	PublicKey    []byte `json:"mldsa44Ed25519Public"` // the ML-DSA-44 public key, then the Ed25519 public key
	KeyAccess
}

// Check reports an error for a key that the helper can't use.
func (k MLDSA44Ed25519HelperKey) Check() error {
	if len(k.SealerKey) == 0 || len(k.SealerKEMKey) == 0 || len(k.Sealed) != SealedMLDSA44Ed25519Size {
		return errors.New("the sealed " + sshkey.MLDSA44Ed25519Type + " key has the wrong form")
	}
	if _, err := sshkey.ParseMLDSA44Ed25519Key(k.Public().Blob()); err != nil {
		return err
	}
	return nil
}

// Public is the key's public part.
func (k MLDSA44Ed25519HelperKey) Public() sshkey.MLDSA44Ed25519Key {
	return splitMLDSA44Ed25519(k.PublicKey)
}

// Blob is the key's ssh public key blob.
func (k MLDSA44Ed25519HelperKey) Blob() []byte { return k.Public().Blob() }

// CreateMLDSA44Ed25519 makes a new ssh-mldsa44-ed25519 key in Go and has the helper seal it
// for two new sealer keys (ML-KEM-1024 and P-256) in the Secure Enclave. No Touch ID.
func (h Helper) CreateMLDSA44Ed25519() (MLDSA44Ed25519HelperKey, error) {
	key, err := NewMLDSA44Ed25519()
	if err != nil {
		return MLDSA44Ed25519HelperKey{}, err
	}
	defer clear(key)
	pub, err := MLDSA44Ed25519Public(key)
	if err != nil {
		return MLDSA44Ed25519HelperKey{}, err
	}
	public := joinMLDSA44Ed25519(pub)
	req := map[string]any{"op": "seal-mldsa44-ed25519", "mldsa44Ed25519Key": key, "mldsa44Ed25519Public": public}
	var answer struct {
		SealerKey    []byte `json:"sealerKey"`
		SealerKEMKey []byte `json:"sealerKemKey"`
		Sealed       []byte `json:"sealedMldsa44Ed25519"`
	}
	if err := h.run(req, &answer, time.Minute); err != nil {
		return MLDSA44Ed25519HelperKey{}, err
	}
	k := MLDSA44Ed25519HelperKey{SealerKey: answer.SealerKey, SealerKEMKey: answer.SealerKEMKey, Sealed: answer.Sealed, PublicKey: public, KeyAccess: currentSet}
	if err := k.Check(); err != nil {
		return MLDSA44Ed25519HelperKey{}, fmt.Errorf("the helper made a key nimble can't use: %w", err)
	}
	return k, nil
}

// SignMLDSA44Ed25519 returns the ssh-mldsa44-ed25519 signature of data with k: the helper
// opens the key after one Touch ID, with reason as the text of its dialog, and Go checks it
// against the public key and signs with it.
func (h Helper) SignMLDSA44Ed25519(k MLDSA44Ed25519HelperKey, data []byte, reason string) ([]byte, error) {
	if err := k.Check(); err != nil {
		return nil, err
	}
	req := map[string]any{
		"op": "unseal-mldsa44-ed25519", "reason": reason,
		"sealerKey": k.SealerKey, "sealerKemKey": k.SealerKEMKey,
		"sealedMldsa44Ed25519": k.Sealed, "mldsa44Ed25519Public": k.PublicKey,
	}
	var answer struct {
		Key []byte `json:"mldsa44Ed25519Key"`
	}
	defer func() { clear(answer.Key) }()
	if err := h.run(req, &answer, 3*time.Minute); err != nil { // Touch ID waits for the user
		return nil, err
	}
	return SignMLDSA44Ed25519(answer.Key, k.Public(), data)
}
