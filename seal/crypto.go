package seal

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/nimblescape/nimble/seal/sshkey"
)

// The algorithms of version 1: HPKE (RFC 9180) with the KEM ML-KEM-1024 + P-384
// (MLKEM1024-P384 of draft-ietf-hpke-pq) and the KDF HKDF-SHA512, then AES-256-GCM. All
// of them are the Go standard library's.
//
//	data key   32 random bytes per sealing
//	data       nonce (12 random bytes) || AES-256-GCM(data key, nonce, secret, header)
//	stanza     enc, context = HPKE base mode to the recipient's public key, info = kekInfo,
//	           export only; KEK = the context's export of kekContext, 32 bytes
//	           wrapped = AES-256-GCM(KEK, 12 zero bytes, data key, header)
//	header     the authenticated name and labels (see header)
//
// Each KEK encrypts exactly one data key, so a fixed nonce is safe. A recipient's public key
// is the ML-KEM-1024 encapsulation key (1568 bytes) followed by the uncompressed P-384 point
// (97 bytes); enc is the ML-KEM-1024 ciphertext (1568 bytes) followed by an ephemeral P-384
// point (97 bytes).
const (
	kekInfo    = "nimble seal 1"
	kekContext = "key-wrapping key"
)

var (
	sealKEM = hpke.MLKEM1024P384()
	sealKDF = hpke.HKDFSHA512()
)

// The sizes of a recipient's public key and of enc.
const (
	PublicSize = mlkem.EncapsulationKeySize1024 + sshkey.P384PointSize
	EncSize    = mlkem.CiphertextSize1024 + sshkey.P384PointSize
)

var errWrongKey = errors.New("the key doesn't open this token")

// header is the additional data that binds the name and the labels to the token: a
// changed name or label makes it unreadable.
func header(name string, labels Labels) []byte {
	var b strings.Builder
	b.WriteString("nimble seal 1\nname " + name + "\n")
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		b.WriteString("label " + k + " " + labels[k] + "\n")
	}
	return []byte(b.String())
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// newKEK runs the sender's side of a stanza for the public key of a recipient: it returns
// enc, which goes into the stanza, and the stanza's key-wrapping key.
func newKEK(public []byte) (enc, kek []byte, err error) {
	pk, err := sealKEM.NewPublicKey(public)
	if err != nil {
		return nil, nil, err
	}
	enc, s, err := hpke.NewSender(pk, sealKDF, hpke.ExportOnly(), []byte(kekInfo))
	if err != nil {
		return nil, nil, err
	}
	kek, err = s.Export(kekContext, 32)
	return enc, kek, err
}

// kekFor runs the recipient's side of a stanza with private key k: it returns the
// key-wrapping key of the stanza with enc. An agent that opens a stanza returns this key.
func kekFor(k hpke.PrivateKey, enc []byte) ([]byte, error) {
	r, err := hpke.NewRecipient(enc, k, sealKDF, hpke.ExportOnly(), []byte(kekInfo))
	if err != nil {
		return nil, errWrongKey
	}
	return r.Export(kekContext, 32)
}

func (t *Token) encrypt(secret []byte, to []Recipient) error {
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		return err
	}
	defer clear(dek)
	ad := header(t.Name, t.Labels)
	gcm, err := newGCM(dek)
	if err != nil {
		return err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	t.data = gcm.Seal(nonce, nonce, secret, ad)
	t.stanzas = nil
	for _, r := range to {
		enc, kek, err := newKEK(r.Public)
		if err != nil {
			return fmt.Errorf("recipient %s: %w", r.Name, err)
		}
		kgcm, err := newGCM(kek)
		clear(kek)
		if err != nil {
			return err
		}
		wrapped := kgcm.Seal(nil, make([]byte, kgcm.NonceSize()), dek, ad)
		t.stanzas = append(t.stanzas, stanza{Recipient: r, Ephemeral: enc, Wrapped: wrapped})
	}
	return nil
}

// decrypt opens the stanza s with its key-wrapping key and returns the secret.
func (t *Token) decrypt(s stanza, kek []byte) ([]byte, error) {
	ad := header(t.Name, t.Labels)
	kgcm, err := newGCM(kek)
	if err != nil {
		return nil, err
	}
	dek, err := kgcm.Open(nil, make([]byte, kgcm.NonceSize()), s.Wrapped, ad)
	if err != nil {
		return nil, errWrongKey
	}
	defer clear(dek)
	gcm, err := newGCM(dek)
	if err != nil {
		return nil, err
	}
	if len(t.data) < gcm.NonceSize() {
		return nil, errors.New("the sealed data is too short")
	}
	n := gcm.NonceSize()
	secret, err := gcm.Open(nil, t.data[:n], t.data[n:], ad)
	if err != nil {
		return nil, errors.New("the sealed data is damaged, or its name or labels were changed")
	}
	return secret, nil
}

// fido2Key derives the key of a FIDO2 recipient from the hmac-secret of its credential.
func fido2Key(hmacSecret []byte) (hpke.PrivateKey, error) {
	ikm, err := hkdf.Key(sha512.New, hmacSecret, nil, "nimble seal 1 fido2", 64)
	if err != nil {
		return nil, err
	}
	defer clear(ikm)
	return sealKEM.DeriveKeyPair(ikm)
}

// knownKey is the private key of a stanza whose two shared secrets were computed
// elsewhere: the enclave helper decapsulates in the Secure Enclave and runs the P-384 key
// agreement with one Touch ID, and Go's HPKE does the rest. public is the recipient's
// public key, enc the stanza's, pq the ML-KEM-1024 shared secret and t the P-384 one.
func knownKey(public, enc, pq, t []byte) (hpke.PrivateKey, error) {
	if len(public) != PublicSize || len(enc) != EncSize || len(pq) != mlkem.SharedKeySize || len(t) != 48 {
		return nil, errors.New("wrong length of a key, a ciphertext or a shared secret")
	}
	ek, err := mlkem.NewEncapsulationKey1024(public[:mlkem.EncapsulationKeySize1024])
	if err != nil {
		return nil, err
	}
	pub, err := ecdh.P384().NewPublicKey(public[mlkem.EncapsulationKeySize1024:])
	if err != nil {
		return nil, err
	}
	return hpke.NewHybridPrivateKey(
		knownDecapsulation{ek: ek, ct: enc[:mlkem.CiphertextSize1024], shared: pq},
		knownExchange{pub: pub, peer: enc[mlkem.CiphertextSize1024:], shared: t})
}

// knownDecapsulation is the ML-KEM-1024 half of knownKey: it answers only its ciphertext.
type knownDecapsulation struct {
	ek         *mlkem.EncapsulationKey1024
	ct, shared []byte
}

func (d knownDecapsulation) Encapsulator() crypto.Encapsulator { return d.ek }

func (d knownDecapsulation) Decapsulate(ct []byte) ([]byte, error) {
	if !bytes.Equal(ct, d.ct) {
		return nil, errors.New("another ML-KEM-1024 ciphertext than the one decapsulated")
	}
	return bytes.Clone(d.shared), nil
}

// knownExchange is the P-384 half of knownKey: it answers only its peer point.
type knownExchange struct {
	pub          *ecdh.PublicKey
	peer, shared []byte
}

func (x knownExchange) PublicKey() *ecdh.PublicKey { return x.pub }

func (x knownExchange) Curve() ecdh.Curve { return ecdh.P384() }

func (x knownExchange) ECDH(peer *ecdh.PublicKey) ([]byte, error) {
	if !bytes.Equal(peer.Bytes(), x.peer) {
		return nil, errors.New("another P-384 point than the one agreed with")
	}
	return bytes.Clone(x.shared), nil
}
