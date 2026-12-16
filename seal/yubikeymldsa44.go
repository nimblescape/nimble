package seal

import (
	"bytes"
	"crypto/ecdh"
	"errors"
	"fmt"

	"github.com/nimblescape/nimble/seal/internal/piv"
	"github.com/nimblescape/nimble/seal/sshkey"
)

// The ssh-mldsa44-ed25519 key of a YubiKey on Linux (mldsa44.go): Go makes it and signs with
// it. The PIV application of a YubiKey has no ML-DSA-44, and Ed25519 only from firmware 5.7,
// so no half stays in the YubiKey: the 64-byte private key is sealed for the sealing key of
// the YubiKey, the same as for its ssh-mldsa87-p384 key (yubikeyssh.go): ML-KEM-1024 from the
// hmac-secret of the FIDO2 credential + P-384 in PIV slot 9d. So the key opens only with the
// YubiKey: the PIV PIN, the FIDO2 PIN and one touch. The HPKE info is
// yubikeyMLDSA44SealInfo followed by SHA-512 of the ssh public key blob. The sealed key is enc
// (1665 bytes), the encrypted key (64 bytes) and the AES-256-GCM tag (16 bytes): 1745 bytes.

const yubikeyMLDSA44SealInfo = "nimble yubikey ssh-mldsa44-ed25519 v1"

// SealedYubiKeyMLDSA44Ed25519Size is the size of a sealed ssh-mldsa44-ed25519 key of a YubiKey.
const SealedYubiKeyMLDSA44Ed25519Size = EncSize + MLDSA44Ed25519KeySize + 16

// YubiKeyMLDSA44Ed25519 is the ssh-mldsa44-ed25519 key of a YubiKey: what nimble keeps of it.
// The private key is sealed for the YubiKey, so the record may be shared: a workstation with
// the YubiKey plugged in signs with it.
type YubiKeyMLDSA44Ed25519 struct {
	Serial       uint32 `json:"serial"`               // the YubiKey's serial number
	Credential   []byte `json:"fido2Credential"`      // the FIDO2 credential of the hmac-secret
	KEMPublic    []byte `json:"kemPublic"`            // ML-KEM-1024 encapsulation key, from the hmac-secret
	SealerPublic []byte `json:"sealerPublic"`         // P-384 point of PIV slot 9d
	PublicKey    []byte `json:"mldsa44Ed25519Public"` // the ML-DSA-44 public key, then the Ed25519 public key
	Sealed       []byte `json:"sealedMldsa44Ed25519"` // the sealed private key
}

// Public is the key's ssh-mldsa44-ed25519 public key.
func (k YubiKeyMLDSA44Ed25519) Public() sshkey.MLDSA44Ed25519Key {
	return splitMLDSA44Ed25519(k.PublicKey)
}

// Blob is the key's ssh public key blob.
func (k YubiKeyMLDSA44Ed25519) Blob() []byte { return k.Public().Blob() }

// Check reports a record that nimble can't use.
func (k YubiKeyMLDSA44Ed25519) Check() error {
	if _, err := sshkey.ParseMLDSA44Ed25519Key(k.Blob()); err != nil {
		return err
	}
	if len(k.KEMPublic) != 1568 || len(k.SealerPublic) != sshkey.P384PointSize || len(k.Sealed) != SealedYubiKeyMLDSA44Ed25519Size || len(k.Credential) == 0 {
		return errors.New("an incomplete YubiKey " + sshkey.MLDSA44Ed25519Type + " key")
	}
	if _, err := ecdh.P384().NewPublicKey(k.SealerPublic); err != nil {
		return fmt.Errorf("the P-384 key of PIV slot 9d: %w", err)
	}
	return nil
}

// createYubiKeyMLDSA44 makes an ssh-mldsa44-ed25519 key in Go and seals it for the sealing
// key of the YubiKey c, which its ssh-mldsa87-p384 key pq names. hmac is the hmac-secret of
// pq's FIDO2 credential, pin the PIV PIN: the seal must open on the YubiKey before anyone
// relies on it.
func createYubiKeyMLDSA44(c *piv.Card, pq YubiKeyPQ, pin, hmac []byte) (YubiKeyMLDSA44Ed25519, error) {
	if err := pq.Check(); err != nil {
		return YubiKeyMLDSA44Ed25519{}, err
	}
	dk, err := openSealingKey(c, pq.SealerPublic, pq.KEMPublic, pin, hmac)
	if err != nil {
		return YubiKeyMLDSA44Ed25519{}, err
	}
	key, err := NewMLDSA44Ed25519()
	if err != nil {
		return YubiKeyMLDSA44Ed25519{}, err
	}
	defer clear(key)
	pub, err := MLDSA44Ed25519Public(key)
	if err != nil {
		return YubiKeyMLDSA44Ed25519{}, err
	}
	k := YubiKeyMLDSA44Ed25519{Serial: pq.Serial, Credential: pq.Credential, KEMPublic: pq.KEMPublic,
		SealerPublic: pq.SealerPublic, PublicKey: joinMLDSA44Ed25519(pub)}
	if k.Sealed, err = sealForYubiKey(yubikeyMLDSA44SealInfo, k.KEMPublic, k.SealerPublic, k.Blob(), key); err != nil {
		return YubiKeyMLDSA44Ed25519{}, err
	}
	opened, err := openForYubiKey(yubikeyMLDSA44SealInfo, dk, slot9d(c, k.SealerPublic), k.Blob(), k.Sealed)
	if err != nil {
		return YubiKeyMLDSA44Ed25519{}, err
	}
	defer clear(opened)
	if !bytes.Equal(opened, key) {
		return YubiKeyMLDSA44Ed25519{}, errors.New("the sealed " + sshkey.MLDSA44Ed25519Type + " key does not open on the YubiKey")
	}
	return k, k.Check()
}

// signYubiKeyMLDSA44 signs data with the key k of the YubiKey c: the PIN (once per session),
// the key opened with the hmac-secret hmac and slot 9d, both halves signed in Go. It returns
// the ssh-mldsa44-ed25519 signature, checked.
func signYubiKeyMLDSA44(c *piv.Card, k YubiKeyMLDSA44Ed25519, pin, hmac, data []byte) ([]byte, error) {
	if err := k.Check(); err != nil {
		return nil, err
	}
	dk, err := openSealingKey(c, k.SealerPublic, k.KEMPublic, pin, hmac)
	if err != nil {
		return nil, err
	}
	key, err := openForYubiKey(yubikeyMLDSA44SealInfo, dk, slot9d(c, k.SealerPublic), k.Blob(), k.Sealed)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	return SignMLDSA44Ed25519(key, k.Public(), data)
}

// CreateMLDSA44Ed25519 makes the ssh-mldsa44-ed25519 key of this YubiKey, sealed for the
// sealing key of its ssh-mldsa87-p384 key pq (see createYubiKeyMLDSA44); hmac returns the
// hmac-secret of pq's FIDO2 credential.
func (y *YubiKeyPIV) CreateMLDSA44Ed25519(pq YubiKeyPQ, pin []byte, hmac func(cred []byte) ([]byte, error)) (YubiKeyMLDSA44Ed25519, error) {
	if pq.Serial != y.Serial {
		return YubiKeyMLDSA44Ed25519{}, fmt.Errorf("the key is on the YubiKey %d, not on %d", pq.Serial, y.Serial)
	}
	secret, err := hmac(pq.Credential)
	if err != nil {
		return YubiKeyMLDSA44Ed25519{}, err
	}
	defer clear(secret)
	return createYubiKeyMLDSA44(y.app, pq, pin, secret)
}

// SignMLDSA44Ed25519 signs data with the ssh-mldsa44-ed25519 key k of this YubiKey (see
// signYubiKeyMLDSA44); hmac returns the hmac-secret of the key's FIDO2 credential.
func (y *YubiKeyPIV) SignMLDSA44Ed25519(k YubiKeyMLDSA44Ed25519, pin []byte, hmac func(cred []byte) ([]byte, error), data []byte) ([]byte, error) {
	if k.Serial != y.Serial {
		return nil, fmt.Errorf("the key is on the YubiKey %d, not on %d", k.Serial, y.Serial)
	}
	secret, err := hmac(k.Credential)
	if err != nil {
		return nil, err
	}
	defer clear(secret)
	return signYubiKeyMLDSA44(y.app, k, pin, secret, data)
}
