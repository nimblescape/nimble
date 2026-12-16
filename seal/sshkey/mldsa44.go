package sshkey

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
// private keys. Package seal makes the private key, seals it and signs with it.
//
// Wire formats, as in the draft and in OpenSSH:
//
//	public key   string "ssh-mldsa44-ed25519", string (ML-DSA-44 public key, 1312 bytes ||
//	             Ed25519 public key, 32 bytes)
//	signature    string "ssh-mldsa44-ed25519", string (ML-DSA-44 signature, 2420 bytes ||
//	             Ed25519 signature, 64 bytes)
//
// Both parts sign M' of the signed data (MLDSA44Ed25519Message): ML-DSA-44 with the label as
// its context, Ed25519 over M' itself.

// MLDSA44Ed25519Type is the key and signature type of an ML-DSA-44 + Ed25519 ssh key.
const MLDSA44Ed25519Type = "ssh-mldsa44-ed25519"

// MLDSA44Ed25519Label is the draft's label of the type: part of M', and the ML-DSA context.
const MLDSA44Ed25519Label = "COMPSIG-MLDSA44-Ed25519-SHA512"

// MLDSA44Ed25519Message is M' of an ssh-mldsa44-ed25519 signature of data (message).
func MLDSA44Ed25519Message(data []byte) []byte { return message(MLDSA44Ed25519Label, data) }

// MLDSA44Ed25519Key is the public part of an ssh-mldsa44-ed25519 key.
type MLDSA44Ed25519Key struct {
	MLDSA   []byte // ML-DSA-44 public key, FIPS 204 encoding, 1312 bytes
	Ed25519 []byte // Ed25519 public key, 32 bytes
}

// Blob is the ssh wire form of the key (what authorized_keys holds in base64).
func (k MLDSA44Ed25519Key) Blob() []byte {
	inner := make([]byte, 0, len(k.MLDSA)+len(k.Ed25519))
	inner = append(append(inner, k.MLDSA...), k.Ed25519...)
	return AppendString(AppendString(nil, []byte(MLDSA44Ed25519Type)), inner)
}

// ParseMLDSA44Ed25519Key reads an ssh-mldsa44-ed25519 public key blob and checks both keys.
func ParseMLDSA44Ed25519Key(blob []byte) (MLDSA44Ed25519Key, error) {
	rd := NewReader(blob)
	typ, inner := rd.String(), rd.String()
	n := mldsa.MLDSA44().PublicKeySize()
	if !rd.Done() || string(typ) != MLDSA44Ed25519Type || len(inner) != n+ed25519.PublicKeySize {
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

// MLDSA44Ed25519Signature is the ssh signature blob for the two parts: the ML-DSA-44
// signature and the Ed25519 signature of M'.
func MLDSA44Ed25519Signature(mldsaSig, ed25519Sig []byte) []byte {
	inner := append(append([]byte(nil), mldsaSig...), ed25519Sig...)
	return AppendString(AppendString(nil, []byte(MLDSA44Ed25519Type)), inner)
}

// Verify checks an ssh-mldsa44-ed25519 signature blob of data: both parts must verify.
func (k MLDSA44Ed25519Key) Verify(data, sig []byte) error {
	pq, err := k.mldsaKey()
	if err != nil {
		return err
	}
	rd := NewReader(sig)
	typ, inner := rd.String(), rd.String()
	n := mldsa.MLDSA44().SignatureSize()
	if !rd.Done() || string(typ) != MLDSA44Ed25519Type || len(inner) != n+ed25519.SignatureSize {
		return errors.New("not an " + MLDSA44Ed25519Type + " signature")
	}
	m := MLDSA44Ed25519Message(data)
	if err := mldsa.Verify(pq, m, inner[:n], &mldsa.Options{Context: MLDSA44Ed25519Label}); err != nil {
		return errors.New("the ML-DSA-44 signature does not verify")
	}
	if !ed25519.Verify(ed25519.PublicKey(k.Ed25519), m, inner[n:]) {
		return errors.New("the Ed25519 signature does not verify")
	}
	return nil
}
