package seal

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"errors"
	"fmt"
)

// The level of ssh keys below ssh-mldsa87-p384 is ssh-mldsa44-ed25519
// (draft-ietf-sshm-composite-sigs, as in OpenSSH 10.6 and golang.org/x/crypto/ssh): an
// ML-DSA-44 key and an Ed25519 key, which both sign every message. A forger needs both
// private keys. The Secure Enclave has neither ML-DSA-44 nor Ed25519, and the PIV application
// of a YubiKey has no ML-DSA-44. So Go makes the key and signs with it, and the key is sealed:
// on a Mac in the Secure Enclave (ML-KEM-1024 + P-256, the enclave helper), for a YubiKey on
// Linux with ML-KEM-1024 + P-384 (yubikeyssh.go).
//
// Wire formats, as in the draft and in OpenSSH:
//
//	private key  the ML-DSA-44 seed (32 bytes) || the Ed25519 seed (32 bytes): 64 bytes
//	public key   string "ssh-mldsa44-ed25519", string (ML-DSA-44 public key, 1312 bytes ||
//	             Ed25519 public key, 32 bytes)
//	signature    string "ssh-mldsa44-ed25519", string (ML-DSA-44 signature, 2420 bytes ||
//	             Ed25519 signature, 64 bytes)
//
// Both parts sign M' of the signed data (compositeMessage with MLDSA44Ed25519Label):
// ML-DSA-44 with the label as its context, Ed25519 over M' itself.

// MLDSA44Ed25519Type is the key and signature type of an ML-DSA-44 + Ed25519 ssh key.
const MLDSA44Ed25519Type = "ssh-mldsa44-ed25519"

// MLDSA44Ed25519Label is the draft's label of the type: part of M', and the ML-DSA context.
const MLDSA44Ed25519Label = "COMPSIG-MLDSA44-Ed25519-SHA512"

// MLDSA44Ed25519KeySize is the size of a private key: the two seeds.
const MLDSA44Ed25519KeySize = mldsa.PrivateKeySize + ed25519.SeedSize

// MLDSA44Ed25519Key is the public part of an ssh-mldsa44-ed25519 key.
type MLDSA44Ed25519Key struct {
	MLDSA   []byte // ML-DSA-44 public key, FIPS 204 encoding, 1312 bytes
	Ed25519 []byte // Ed25519 public key, 32 bytes
}

// Blob is the ssh wire form of the key (what authorized_keys holds in base64).
func (k MLDSA44Ed25519Key) Blob() []byte {
	inner := make([]byte, 0, len(k.MLDSA)+len(k.Ed25519))
	inner = append(append(inner, k.MLDSA...), k.Ed25519...)
	var b bytes.Buffer
	putString(&b, []byte(MLDSA44Ed25519Type))
	putString(&b, inner)
	return b.Bytes()
}

// ParseMLDSA44Ed25519Key reads an ssh-mldsa44-ed25519 public key blob and checks both keys.
func ParseMLDSA44Ed25519Key(blob []byte) (MLDSA44Ed25519Key, error) {
	rd := &reader{b: blob}
	typ, inner := rd.string(), rd.string()
	n := mldsa.MLDSA44().PublicKeySize()
	if rd.err != nil || len(rd.b) != 0 || string(typ) != MLDSA44Ed25519Type || len(inner) != n+ed25519.PublicKeySize {
		return MLDSA44Ed25519Key{}, errors.New("not an " + MLDSA44Ed25519Type + " public key")
	}
	k := MLDSA44Ed25519Key{MLDSA: bytes.Clone(inner[:n]), Ed25519: bytes.Clone(inner[n:])}
	if _, err := k.mldsaKey(); err != nil {
		return MLDSA44Ed25519Key{}, err
	}
	return k, nil
}

// mldsaKey is the ML-DSA-44 part of the key, after a check of both parts.
func (k MLDSA44Ed25519Key) mldsaKey() (*mldsa.PublicKey, error) {
	pq, err := mldsa.NewPublicKey(mldsa.MLDSA44(), k.MLDSA)
	if err != nil {
		return nil, fmt.Errorf("the ML-DSA-44 part of the key: %w", err)
	}
	if len(k.Ed25519) != ed25519.PublicKeySize {
		return nil, errors.New("the Ed25519 part of the key has the wrong length")
	}
	return pq, nil
}

// Verify checks an ssh-mldsa44-ed25519 signature blob of data: both parts must verify.
func (k MLDSA44Ed25519Key) Verify(data, sig []byte) error {
	pq, err := k.mldsaKey()
	if err != nil {
		return err
	}
	rd := &reader{b: sig}
	typ, inner := rd.string(), rd.string()
	n := mldsa.MLDSA44().SignatureSize()
	if rd.err != nil || len(rd.b) != 0 || string(typ) != MLDSA44Ed25519Type || len(inner) != n+ed25519.SignatureSize {
		return errors.New("not an " + MLDSA44Ed25519Type + " signature")
	}
	m := compositeMessage(MLDSA44Ed25519Label, data)
	if err := mldsa.Verify(pq, m, inner[:n], &mldsa.Options{Context: MLDSA44Ed25519Label}); err != nil {
		return errors.New("the ML-DSA-44 signature does not verify")
	}
	if !ed25519.Verify(ed25519.PublicKey(k.Ed25519), m, inner[n:]) {
		return errors.New("the Ed25519 signature does not verify")
	}
	return nil
}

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
		return mldsa44Ed25519{}, fmt.Errorf("an %s private key has %d bytes, not %d", MLDSA44Ed25519Type, MLDSA44Ed25519KeySize, len(key))
	}
	pq, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), key[:mldsa.PrivateKeySize])
	if err != nil {
		return mldsa44Ed25519{}, err
	}
	return mldsa44Ed25519{pq: pq, ed: ed25519.NewKeyFromSeed(key[mldsa.PrivateKeySize:])}, nil
}

func (p mldsa44Ed25519) public() MLDSA44Ed25519Key {
	return MLDSA44Ed25519Key{MLDSA: p.pq.PublicKey().Bytes(), Ed25519: bytes.Clone(p.ed[ed25519.SeedSize:])}
}

// MLDSA44Ed25519Public is the public key of the private key key.
func MLDSA44Ed25519Public(key []byte) (MLDSA44Ed25519Key, error) {
	p, err := openMLDSA44Ed25519(key)
	if err != nil {
		return MLDSA44Ed25519Key{}, err
	}
	defer clear(p.ed)
	return p.public(), nil
}

// SignMLDSA44Ed25519 signs data with the private key key, whose public key must be want, and
// returns the ssh signature blob, checked.
func SignMLDSA44Ed25519(key []byte, want MLDSA44Ed25519Key, data []byte) ([]byte, error) {
	p, err := openMLDSA44Ed25519(key)
	if err != nil {
		return nil, err
	}
	defer clear(p.ed)
	if !bytes.Equal(p.public().Blob(), want.Blob()) {
		return nil, errors.New("the opened " + MLDSA44Ed25519Type + " key is not the key's")
	}
	m := compositeMessage(MLDSA44Ed25519Label, data)
	pqSig, err := p.pq.Sign(nil, m, &mldsa.Options{Context: MLDSA44Ed25519Label})
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	putString(&b, []byte(MLDSA44Ed25519Type))
	putString(&b, append(pqSig, ed25519.Sign(p.ed, m)...))
	sig := b.Bytes()
	if err := want.Verify(data, sig); err != nil {
		return nil, fmt.Errorf("the %s signature does not verify: %w", MLDSA44Ed25519Type, err)
	}
	return sig, nil
}

// splitMLDSA44Ed25519 reads a public key as the key records keep it: the ML-DSA-44 public
// key, then the Ed25519 public key. ParseMLDSA44Ed25519Key of its Blob checks it.
func splitMLDSA44Ed25519(public []byte) MLDSA44Ed25519Key {
	n := min(mldsa.MLDSA44().PublicKeySize(), len(public))
	return MLDSA44Ed25519Key{MLDSA: public[:n], Ed25519: public[n:]}
}

// joinMLDSA44Ed25519 is the public key as the key records keep it (splitMLDSA44Ed25519).
func joinMLDSA44Ed25519(k MLDSA44Ed25519Key) []byte {
	return append(bytes.Clone(k.MLDSA), k.Ed25519...)
}
