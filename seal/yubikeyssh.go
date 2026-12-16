package seal

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/sha512"
	"errors"
	"fmt"
)

// A post-quantum ssh key of a YubiKey on Linux is an ssh-mldsa87-p384 key, ML-DSA-87 +
// ECDSA P-384, as a Mac's (package sshkey), with two halves:
//
//   - P-384: the key in PIV slot 9a (authentication) of the YubiKey, made there; it never
//     leaves the YubiKey, which signs with it after the PIV PIN and a touch.
//   - ML-DSA-87: Go signs with it. Its 32-byte seed is sealed for a hybrid key whose two
//     private halves stay with the YubiKey: ML-KEM-1024, derived from the hmac-secret of a
//     FIDO2 credential (FIDO2 PIN and touch), and P-384, the key in PIV slot 9d (key
//     management), which runs the key agreement on the YubiKey (PIV PIN).
//
// The seal is HPKE (RFC 9180) in base mode with the KEM MLKEM1024-P384 (draft-ietf-hpke-pq),
// the KDF HKDF-SHA512 and the AEAD AES-256-GCM, all of Go's standard library, as the seal of
// nimble token. info is yubikeySealInfo followed by SHA-512 of the ssh public key blob, so a
// sealed seed opens only for its own key. The sealed seed is enc (ML-KEM-1024 ciphertext,
// 1568 bytes, and an ephemeral P-384 point, 97 bytes) followed by the encrypted seed and the
// AES-256-GCM tag: 1665 + 32 + 16 = 1713 bytes.
//
// The ML-KEM-1024 key and the key of slot 9d are the sealing key of the YubiKey. Its
// ssh-mldsa44-ed25519 key (yubikeymldsa44.go) is sealed for the same sealing key, with its own
// info. yubikeyKEM keeps the derivation of the first key, so that both use one FIDO2
// credential.

const yubikeySealInfo = "nimble yubikey ssh-mldsa87-p384 v1"

// SealedMLDSASize is the size of a sealed ML-DSA-87 seed.
const SealedMLDSASize = EncSize + 32 + 16

var (
	yubikeyKDF  = hpke.HKDFSHA512()
	yubikeyAEAD = hpke.AES256GCM()
)

func yubikeyInfo(info string, blob []byte) []byte {
	h := sha512.Sum512(blob)
	return append([]byte(info), h[:]...)
}

// yubikeyKEM derives the ML-KEM-1024 decapsulation key of a YubiKey's sealing key from the
// hmac-secret of its FIDO2 credential.
func yubikeyKEM(hmacSecret []byte) (*mlkem.DecapsulationKey1024, error) {
	if len(hmacSecret) != 32 {
		return nil, fmt.Errorf("an hmac-secret of %d bytes, not 32", len(hmacSecret))
	}
	seed, err := hkdf.Key(sha512.New, hmacSecret, nil, yubikeySealInfo+" mlkem1024", mlkem.SeedSize)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	return mlkem.NewDecapsulationKey1024(seed)
}

// sealMLDSASeed seals the ML-DSA-87 seed of the key with the ssh public key blob for the
// hybrid public key: the ML-KEM-1024 encapsulation key and the P-384 point of slot 9d.
func sealMLDSASeed(kemPublic, slotPublic, blob, seed []byte) ([]byte, error) {
	if len(seed) != 32 {
		return nil, errors.New("an ML-DSA-87 seed has 32 bytes")
	}
	return sealForYubiKey(yubikeySealInfo, kemPublic, slotPublic, blob, seed)
}

// openMLDSASeed opens a sealed seed with the ML-KEM-1024 decapsulation key and the key
// agreement of slot 9d.
func openMLDSASeed(dk *mlkem.DecapsulationKey1024, slot ecdh.KeyExchanger, blob, sealed []byte) ([]byte, error) {
	if len(sealed) != SealedMLDSASize {
		return nil, fmt.Errorf("a sealed ML-DSA-87 seed has %d bytes, not %d", SealedMLDSASize, len(sealed))
	}
	return openForYubiKey(yubikeySealInfo, dk, slot, blob, sealed)
}

// sealForYubiKey seals secret for the hybrid public key of a YubiKey (the ML-KEM-1024
// encapsulation key and the P-384 point of slot 9d), with info followed by SHA-512 of the
// ssh public key blob as the HPKE info.
func sealForYubiKey(info string, kemPublic, slotPublic, blob, secret []byte) ([]byte, error) {
	ek, err := mlkem.NewEncapsulationKey1024(kemPublic)
	if err != nil {
		return nil, fmt.Errorf("the ML-KEM-1024 key of the YubiKey: %w", err)
	}
	pt, err := ecdh.P384().NewPublicKey(slotPublic)
	if err != nil {
		return nil, fmt.Errorf("the P-384 key of PIV slot 9d: %w", err)
	}
	pk, err := hpke.NewHybridPublicKey(ek, pt)
	if err != nil {
		return nil, err
	}
	return hpke.Seal(pk, yubikeyKDF, yubikeyAEAD, yubikeyInfo(info, blob), secret)
}

// openForYubiKey opens what sealForYubiKey sealed, with the ML-KEM-1024 decapsulation key and
// the key agreement of slot 9d.
func openForYubiKey(info string, dk *mlkem.DecapsulationKey1024, slot ecdh.KeyExchanger, blob, sealed []byte) ([]byte, error) {
	k, err := hpke.NewHybridPrivateKey(dk, slot)
	if err != nil {
		return nil, err
	}
	secret, err := hpke.Open(k, yubikeyKDF, yubikeyAEAD, yubikeyInfo(info, blob), sealed)
	if err != nil {
		return nil, errors.New("the YubiKey does not open this key: another YubiKey, another FIDO2 credential, or a damaged key file")
	}
	return secret, nil
}

// slotExchanger is the P-384 key of PIV slot 9d as an ecdh.KeyExchanger: the YubiKey runs
// each key agreement.
type slotExchanger struct {
	public *ecdh.PublicKey
	agree  func(peer *ecdh.PublicKey) ([]byte, error)
}

func (s slotExchanger) PublicKey() *ecdh.PublicKey { return s.public }

func (s slotExchanger) Curve() ecdh.Curve { return ecdh.P384() }

func (s slotExchanger) ECDH(peer *ecdh.PublicKey) ([]byte, error) { return s.agree(peer) }
