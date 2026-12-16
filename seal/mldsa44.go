package seal

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"errors"
	"fmt"

	"github.com/nimblescape/nimble/seal/sshkey"
)

// The private half of an ssh-mldsa44-ed25519 key (package sshkey has the public key and the
// wire formats). The Secure Enclave has neither ML-DSA-44 nor Ed25519, and the PIV
// application of a YubiKey has no ML-DSA-44. So Go makes the key and signs with it, and the
// key is sealed: on a Mac in the Secure Enclave (ML-KEM-1024 + P-256, the enclave helper),
// for a YubiKey on Linux with ML-KEM-1024 + P-384 (yubikeyssh.go).
//
//	private key  the ML-DSA-44 seed (32 bytes) || the Ed25519 seed (32 bytes): 64 bytes

// MLDSA44Ed25519KeySize is the size of a private key: the two seeds.
const MLDSA44Ed25519KeySize = mldsa.PrivateKeySize + ed25519.SeedSize

// NewMLDSA44Ed25519 makes a new ssh-mldsa44-ed25519 private key (MLDSA44Ed25519KeySize
// bytes). The caller seals it and clears it.
func NewMLDSA44Ed25519() ([]byte, error) {
	pq, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		return nil, err
	}
	_, ed, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, err
	}
	defer clear(ed)
	seed := pq.Bytes()
	defer clear(seed)
	key := make([]byte, 0, MLDSA44Ed25519KeySize)
	return append(append(key, seed...), ed[:ed25519.SeedSize]...), nil
}

// mldsa44Ed25519 is an opened ssh-mldsa44-ed25519 private key.
type mldsa44Ed25519 struct {
	pq *mldsa.PrivateKey
	ed ed25519.PrivateKey
}

func openMLDSA44Ed25519(key []byte) (mldsa44Ed25519, error) {
	if len(key) != MLDSA44Ed25519KeySize {
		return mldsa44Ed25519{}, fmt.Errorf("an %s private key has %d bytes, not %d", sshkey.MLDSA44Ed25519Type, MLDSA44Ed25519KeySize, len(key))
	}
	pq, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), key[:mldsa.PrivateKeySize])
	if err != nil {
		return mldsa44Ed25519{}, err
	}
	return mldsa44Ed25519{pq: pq, ed: ed25519.NewKeyFromSeed(key[mldsa.PrivateKeySize:])}, nil
}

func (p mldsa44Ed25519) public() sshkey.MLDSA44Ed25519Key {
	return sshkey.MLDSA44Ed25519Key{MLDSA: p.pq.PublicKey().Bytes(), Ed25519: bytes.Clone(p.ed[ed25519.SeedSize:])}
}

// MLDSA44Ed25519Public is the public key of the private key key.
func MLDSA44Ed25519Public(key []byte) (sshkey.MLDSA44Ed25519Key, error) {
	p, err := openMLDSA44Ed25519(key)
	if err != nil {
		return sshkey.MLDSA44Ed25519Key{}, err
	}
	defer clear(p.ed)
	return p.public(), nil
}

// SignMLDSA44Ed25519 signs data with the private key key, whose public key must be want, and
// returns the ssh signature blob, checked.
func SignMLDSA44Ed25519(key []byte, want sshkey.MLDSA44Ed25519Key, data []byte) ([]byte, error) {
	p, err := openMLDSA44Ed25519(key)
	if err != nil {
		return nil, err
	}
	defer clear(p.ed)
	if !bytes.Equal(p.public().Blob(), want.Blob()) {
		return nil, errors.New("the opened " + sshkey.MLDSA44Ed25519Type + " key is not the key's")
	}
	m := sshkey.MLDSA44Ed25519Message(data)
	pqSig, err := p.pq.Sign(nil, m, &mldsa.Options{Context: sshkey.MLDSA44Ed25519Label})
	if err != nil {
		return nil, err
	}
	sig := sshkey.MLDSA44Ed25519Signature(pqSig, ed25519.Sign(p.ed, m))
	if err := want.Verify(data, sig); err != nil {
		return nil, fmt.Errorf("the %s signature does not verify: %w", sshkey.MLDSA44Ed25519Type, err)
	}
	return sig, nil
}

// splitMLDSA44Ed25519 reads a public key as the key records keep it: the ML-DSA-44 public
// key, then the Ed25519 public key. sshkey.ParseMLDSA44Ed25519Key of its Blob checks it.
func splitMLDSA44Ed25519(public []byte) sshkey.MLDSA44Ed25519Key {
	n := min(mldsa.MLDSA44().PublicKeySize(), len(public))
	return sshkey.MLDSA44Ed25519Key{MLDSA: public[:n], Ed25519: public[n:]}
}

// joinMLDSA44Ed25519 is the public key as the key records keep it (splitMLDSA44Ed25519).
func joinMLDSA44Ed25519(k sshkey.MLDSA44Ed25519Key) []byte {
	return append(bytes.Clone(k.MLDSA), k.Ed25519...)
}
