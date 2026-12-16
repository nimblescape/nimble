package seal

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mlkem"
	"errors"
	"fmt"
	"time"
)

// The daily ssh key of a Mac is an Ed25519 key (ssh-ed25519). The Secure Enclave has no
// Ed25519, so the enclave helper seals the key there in the same way as the P-384 keys:
// with ML-KEM-1024 + ECC, for two keys of the Secure Enclave. For a signature, the helper
// opens the key after one Touch ID, and Go signs with it and clears it.

// Ed25519Type is the ssh key type of a daily key.
const Ed25519Type = "ssh-ed25519"

// SealedEd25519Size is the size of a sealed Ed25519 key: ML-KEM-1024 ciphertext, ephemeral
// P-256 point, AES-GCM nonce, the 32-byte seed and the AES-GCM tag (helper/main.swift).
const SealedEd25519Size = mlkem.CiphertextSize1024 + 65 + 12 + ed25519.SeedSize + 16

// Ed25519HelperKey is a daily ssh key of a Mac, as the enclave helper makes it. SealerKey
// (P-256) and SealerKEMKey (ML-KEM-1024) are the Secure Enclave's encrypted handles of its
// keys and work only on that Mac. SealedEd25519 opens only with both. The file that holds it
// stays on the Mac.
type Ed25519HelperKey struct {
	SealerKey     []byte `json:"sealerKey"`
	SealerKEMKey  []byte `json:"sealerKemKey"`
	SealedEd25519 []byte `json:"sealedEd25519"`
	Ed25519Public []byte `json:"ed25519Public"`
	KeyAccess
}

// Check reports an error for a key that the helper can't use.
func (k Ed25519HelperKey) Check() error {
	if len(k.SealerKey) == 0 || len(k.SealerKEMKey) == 0 || len(k.SealedEd25519) != SealedEd25519Size {
		return errors.New("the sealed Ed25519 key has the wrong form")
	}
	if len(k.Ed25519Public) != ed25519.PublicKeySize {
		return errors.New("the Ed25519 public key has the wrong length")
	}
	return nil
}

// Blob is the key's ssh public key blob.
func (k Ed25519HelperKey) Blob() []byte { return Ed25519Blob(k.Ed25519Public) }

// Ed25519Blob is the ssh public key blob of an Ed25519 public key.
func Ed25519Blob(public []byte) []byte {
	var b bytes.Buffer
	putString(&b, []byte(Ed25519Type))
	putString(&b, public)
	return b.Bytes()
}

// Ed25519Signature is the ssh signature blob of an Ed25519 signature.
func Ed25519Signature(sig []byte) []byte {
	var b bytes.Buffer
	putString(&b, []byte(Ed25519Type))
	putString(&b, sig)
	return b.Bytes()
}

// CreateEd25519 makes a new daily key: the two sealer keys (ML-KEM-1024 and P-256) in the
// Secure Enclave and an Ed25519 key sealed for both. No Touch ID.
func (h Helper) CreateEd25519() (Ed25519HelperKey, error) {
	var k Ed25519HelperKey
	if err := h.run(map[string]any{"op": "create-ed25519"}, &k, time.Minute); err != nil {
		return Ed25519HelperKey{}, err
	}
	if err := k.Check(); err != nil {
		return Ed25519HelperKey{}, fmt.Errorf("the helper made a key nimble can't use: %w", err)
	}
	k.KeyAccess = currentSet
	return k, nil
}

// SignEd25519 returns the Ed25519 signature of data with k: the helper opens the key after
// one Touch ID, with reason as the text of its dialog, and Go signs with it. nimble checks
// the opened key against Ed25519Public before it signs.
func (h Helper) SignEd25519(k Ed25519HelperKey, data []byte, reason string) ([]byte, error) {
	if err := k.Check(); err != nil {
		return nil, err
	}
	req := map[string]any{
		"op": "unseal-ed25519", "reason": reason,
		"sealerKey": k.SealerKey, "sealerKemKey": k.SealerKEMKey,
		"sealedEd25519": k.SealedEd25519, "ed25519Public": k.Ed25519Public,
	}
	var answer struct {
		Seed []byte `json:"ed25519Key"`
	}
	defer func() { clear(answer.Seed) }()
	if err := h.run(req, &answer, 3*time.Minute); err != nil { // Touch ID waits for the user
		return nil, err
	}
	if len(answer.Seed) != ed25519.SeedSize {
		return nil, errors.New("the helper's Ed25519 key has the wrong length")
	}
	key := ed25519.NewKeyFromSeed(answer.Seed)
	defer clear(key)
	if !bytes.Equal(key.Public().(ed25519.PublicKey), k.Ed25519Public) {
		return nil, errors.New("the helper's Ed25519 key does not match the public key")
	}
	return ed25519.Sign(key, data), nil
}
