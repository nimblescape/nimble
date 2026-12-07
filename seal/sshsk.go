package seal

import (
	"bytes"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"math/big"

	"github.com/nimblescape/nimble/seal/internal/macos"
)

// nimble agent signs for the daily ssh keys in the Secure Enclave itself, so the Touch ID
// dialog says what for ("log in to swan as debian") and every use asks anew. A daily key is
// an OpenSSH security-key key, sk-ecdsa-sha2-nistp256@openssh.com; its signatures follow
// OpenSSH's PROTOCOL.u2f, as macOS's ssh-keychain.dylib makes them.

// SKType is the key type of a daily ssh key.
const SKType = "sk-ecdsa-sha2-nistp256@openssh.com"

// SKFlags are the flags nimble's signatures carry: the user was present (0x01) and verified
// (0x04) — Touch ID is both. sshd requires the first unless a key says no-touch-required.
const SKFlags = 0x05

// ParseSKKey reads an sk-ecdsa public key blob: its P-256 point (65 bytes) and application.
func ParseSKKey(blob []byte) (point, application []byte, ok bool) {
	rd := &reader{b: blob}
	typ, curve, point, app := rd.string(), rd.string(), rd.string(), rd.string()
	if rd.err != nil || string(typ) != SKType || string(curve) != "nistp256" || len(point) != 65 || len(rd.b) != 0 {
		return nil, nil, false
	}
	return point, app, true
}

// SKSignedData is what the key signs (ECDSA over its SHA-256) for data: the hash of the
// application, the flags, the counter and the hash of data.
func SKSignedData(application []byte, flags byte, counter uint32, data []byte) []byte {
	app, msg := sha256.Sum256(application), sha256.Sum256(data)
	var b bytes.Buffer
	b.Write(app[:])
	b.WriteByte(flags)
	binary.Write(&b, binary.BigEndian, counter)
	b.Write(msg[:])
	return b.Bytes()
}

// SKSignature is the ssh signature blob for a DER-encoded ECDSA signature of SKSignedData.
func SKSignature(der []byte, flags byte, counter uint32) ([]byte, error) {
	var rs struct{ R, S *big.Int }
	if rest, err := asn1.Unmarshal(der, &rs); err != nil || len(rest) != 0 || rs.R == nil || rs.S == nil {
		return nil, errors.New("the key returned a malformed ECDSA signature")
	}
	var inner bytes.Buffer
	putString(&inner, mpint(rs.R))
	putString(&inner, mpint(rs.S))
	var b bytes.Buffer
	putString(&b, []byte(SKType))
	putString(&b, inner.Bytes())
	b.WriteByte(flags)
	binary.Write(&b, binary.BigEndian, counter)
	return b.Bytes(), nil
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

// EnclaveHas reports whether a key of this Mac's Secure Enclave has the P-256 point (65
// bytes): nimble agent signs only for those. No Touch ID.
func EnclaveHas(point []byte) bool {
	_, ok := enclaveHash(point)
	return ok
}

func enclaveHash(point []byte) ([]byte, bool) {
	keys, err := macos.TokenKeys()
	if err != nil {
		return nil, false
	}
	for _, k := range keys {
		if bytes.Equal(k.Public, point) {
			return k.Hash, true
		}
	}
	return nil, false
}

// EnclaveSign signs msg (ECDSA over its SHA-256, DER) with the Secure Enclave key whose
// point is point. Touch ID asks first; reason is the text of its dialog.
func EnclaveSign(point, msg []byte, reason string) ([]byte, error) {
	hash, ok := enclaveHash(point)
	if !ok {
		return nil, errNoSigningKey
	}
	return macos.Sign(hash, msg, reason)
}

var errNoSigningKey = errors.New("no Secure Enclave key of this Mac has that public key")
