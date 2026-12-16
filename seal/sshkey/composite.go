package sshkey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha512"
	"errors"
	"fmt"
	"math/big"
)

// A post-quantum ssh key is a composite key of type ssh-mldsa87-p384
// (draft-ietf-sshm-composite-sigs-01): an ML-DSA-87 key and a P-384 ECDSA key, which both
// sign every message. A forger needs both private keys. On a Mac, the ML-DSA-87 key is in
// the Secure Enclave and the P-384 key is sealed for it (see the enclave helper of package
// seal).
//
// Wire formats, as in the draft and in OpenSSH:
//
//	public key  string "ssh-mldsa87-p384", string (ML-DSA-87 public key, 2592 bytes ||
//	            string Q, the uncompressed P-384 point of 97 bytes)
//	signature   string "ssh-mldsa87-p384", string (ML-DSA-87 signature, 4627 bytes ||
//	            mpint r || mpint s)
//
// Both parts sign M' (CompositeMessage) of the signed data: ML-DSA-87 with the label as its
// context, ECDSA over SHA-384 of M'.

// CompositeType is the key and signature type of a post-quantum ssh key.
const CompositeType = "ssh-mldsa87-p384"

// CompositeLabel is the draft's label of the type: part of M', and the ML-DSA context.
const CompositeLabel = "COMPSIG-MLDSA87-ECDSA-P384-SHA512"

const (
	// P384PointSize is the size of an uncompressed P-384 point: 0x04 || x || y.
	P384PointSize = 97
	// P384ScalarSize is the size of a P-384 scalar, such as r or s of a signature.
	P384ScalarSize = 48

	compositePrefix   = "CompositeAlgorithmSignatures2025"
	mldsa87PublicSize = 2592
	mldsa87SigSize    = 4627
)

// CompositeMessage is M' of an ssh-mldsa87-p384 signature of data (message).
func CompositeMessage(data []byte) []byte { return message(CompositeLabel, data) }

// message is M' of the composite type with this label (draft-ietf-sshm-composite-sigs): the
// prefix, the label, the context (empty in ssh, so its length byte is 0) and SHA-512 of data.
func message(label string, data []byte) []byte {
	h := sha512.Sum512(data)
	m := make([]byte, 0, len(compositePrefix)+len(label)+1+len(h))
	m = append(m, compositePrefix...)
	m = append(m, label...)
	m = append(m, 0)
	return append(m, h[:]...)
}

// CompositeKey is the public part of a post-quantum ssh key.
type CompositeKey struct {
	MLDSA []byte // ML-DSA-87 public key, FIPS 204 encoding, 2592 bytes
	P384  []byte // uncompressed P-384 point, 97 bytes
}

// Blob is the ssh wire form of the key (what authorized_keys holds in base64).
func (k CompositeKey) Blob() []byte {
	inner := AppendString(append([]byte(nil), k.MLDSA...), k.P384)
	return AppendString(AppendString(nil, []byte(CompositeType)), inner)
}

// ParseCompositeKey reads an ssh-mldsa87-p384 public key blob and checks both keys.
func ParseCompositeKey(blob []byte) (CompositeKey, error) {
	rd := NewReader(blob)
	typ, inner := rd.String(), rd.String()
	if !rd.Done() || string(typ) != CompositeType || len(inner) < mldsa87PublicSize {
		return CompositeKey{}, errors.New("not an " + CompositeType + " public key")
	}
	in := NewReader(inner[mldsa87PublicSize:])
	q := in.String()
	if !in.Done() {
		return CompositeKey{}, errors.New("malformed " + CompositeType + " public key")
	}
	k := CompositeKey{MLDSA: append([]byte(nil), inner[:mldsa87PublicSize]...), P384: append([]byte(nil), q...)}
	if _, _, err := k.Keys(); err != nil {
		return CompositeKey{}, err
	}
	return k, nil
}

// Keys are the two keys of the composite key, each checked.
func (k CompositeKey) Keys() (*mldsa.PublicKey, *ecdsa.PublicKey, error) {
	pq, err := mldsa.NewPublicKey(mldsa.MLDSA87(), k.MLDSA)
	if err != nil {
		return nil, nil, fmt.Errorf("the ML-DSA-87 part of the key: %w", err)
	}
	if len(k.P384) != P384PointSize {
		return nil, nil, errors.New("the P-384 part of the key is not an uncompressed point")
	}
	ec, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), k.P384)
	if err != nil {
		return nil, nil, fmt.Errorf("the P-384 part of the key: %w", err)
	}
	return pq, ec, nil
}

// CompositeSignature is the ssh signature blob for the two parts: the ML-DSA-87 signature
// of M' and the P-384 signature of M' as r || s (48 bytes each, CryptoKit's raw form).
func CompositeSignature(mldsaSig, p384RS []byte) ([]byte, error) {
	if len(mldsaSig) != mldsa87SigSize {
		return nil, fmt.Errorf("an ML-DSA-87 signature has %d bytes, not %d", mldsa87SigSize, len(mldsaSig))
	}
	if len(p384RS) != 2*P384ScalarSize {
		return nil, fmt.Errorf("a raw P-384 signature has %d bytes, not %d", 2*P384ScalarSize, len(p384RS))
	}
	r := new(big.Int).SetBytes(p384RS[:P384ScalarSize])
	s := new(big.Int).SetBytes(p384RS[P384ScalarSize:])
	inner := append([]byte(nil), mldsaSig...)
	inner = AppendString(inner, mpint(r))
	inner = AppendString(inner, mpint(s))
	return AppendString(AppendString(nil, []byte(CompositeType)), inner), nil
}

// Verify checks an ssh-mldsa87-p384 signature blob of data: both parts must verify.
func (k CompositeKey) Verify(data, sig []byte) error {
	pq, ec, err := k.Keys()
	if err != nil {
		return err
	}
	rd := NewReader(sig)
	typ, inner := rd.String(), rd.String()
	if !rd.Done() || string(typ) != CompositeType || len(inner) < mldsa87SigSize {
		return errors.New("not an " + CompositeType + " signature")
	}
	in := NewReader(inner[mldsa87SigSize:])
	r, s := in.String(), in.String()
	if !in.Done() || !canonicalMpint(r) || !canonicalMpint(s) {
		return errors.New("malformed " + CompositeType + " signature")
	}
	m := CompositeMessage(data)
	if err := mldsa.Verify(pq, m, inner[:mldsa87SigSize], &mldsa.Options{Context: CompositeLabel}); err != nil {
		return errors.New("the ML-DSA-87 signature does not verify")
	}
	h := sha512.Sum384(m)
	if !ecdsa.Verify(ec, h[:], new(big.Int).SetBytes(r), new(big.Int).SetBytes(s)) {
		return errors.New("the P-384 signature does not verify")
	}
	return nil
}

// canonicalMpint reports whether b is a positive mpint in its shortest form.
func canonicalMpint(b []byte) bool {
	switch {
	case len(b) == 0 || b[0]&0x80 != 0:
		return false
	case b[0] == 0:
		return len(b) > 1 && b[1]&0x80 != 0
	}
	return true
}

// mpint is the ssh encoding of a non-negative integer: big-endian, a leading zero byte when
// the high bit is set, nothing for zero.
func mpint(n *big.Int) []byte {
	b := n.Bytes()
	if len(b) > 0 && b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return b
}
