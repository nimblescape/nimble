// Package piv speaks the PIV application of a YubiKey (NIST SP 800-73-4 and Yubico's
// extensions) over any transport that sends APDUs, such as pcsc.Card. It has only what
// nimble needs for P-384 keys: select, version and serial, PIN, management key, key
// generation, metadata, ECDSA P-384 signatures and ECDH P-384.
//
// Commands are short APDUs. Data longer than 255 bytes goes in a chain (CLA 0x10), and a
// longer response comes back in parts (status 61xx, GET RESPONSE).
package piv

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/subtle"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
)

// Transmitter sends one APDU and returns the response with its two status bytes.
type Transmitter interface {
	Transmit(apdu []byte) ([]byte, error)
}

// Slot is a key slot of the PIV application, or for Metadata the PIN or the PUK.
type Slot byte

// The slots nimble uses, the management key's, and the references of the PIN and the PUK.
const (
	Authentication Slot = 0x9a // signs
	KeyManagement  Slot = 0x9d // ECDH
	ManagementKey  Slot = 0x9b
	PIN            Slot = 0x80
	PUK            Slot = 0x81
)

// The factory values of the PIN and the PUK of a YubiKey's PIV application.
const (
	DefaultPIN = "123456"
	DefaultPUK = "12345678"
)

// PINPolicy says when a key needs the PIN.
type PINPolicy byte

// PIN policies (Yubico): Once means once per session, which ends when the card is reset.
const (
	PINDefault PINPolicy = 0x00
	PINNever   PINPolicy = 0x01
	PINOnce    PINPolicy = 0x02
	PINAlways  PINPolicy = 0x03
)

// TouchPolicy says when a key needs a touch.
type TouchPolicy byte

// Touch policies (Yubico): Cached accepts a touch of the last 15 seconds.
const (
	TouchDefault TouchPolicy = 0x00
	TouchNever   TouchPolicy = 0x01
	TouchAlways  TouchPolicy = 0x02
	TouchCached  TouchPolicy = 0x03
)

// Algorithm identifiers.
const (
	AlgECCP384 byte = 0x14
	alg3DES    byte = 0x03
	algAES128  byte = 0x08
	algAES192  byte = 0x0a
	algAES256  byte = 0x0c
)

// P384PointSize is the size of an uncompressed P-384 point: 0x04 || x || y.
const P384PointSize = 97

// P384DigestSize is the size of the digest that a P-384 key signs: SHA-384.
const P384DigestSize = 48

// DefaultManagementKey is the management key of a new YubiKey: 3DES before firmware 5.7,
// AES-192 from 5.7, the same 24 bytes.
var DefaultManagementKey = []byte{
	1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8,
}

var aidPIV = []byte{0xa0, 0x00, 0x00, 0x03, 0x08}

// maxParts bounds the parts of one response: 64 KiB in parts of 256 bytes.
const maxParts = 256

const (
	insVerify       = 0x20
	insChangeRef    = 0x24
	insAuthenticate = 0x87
	insGenerate     = 0x47
	insSelect       = 0xa4
	insGetResponse  = 0xc0
	insGetMetadata  = 0xf7
	insGetSerial    = 0xf8
	insGetVersion   = 0xfd
)

// StatusError is a status word of the card that is not 9000.
type StatusError struct {
	Command string
	SW      uint16
}

func (e *StatusError) Error() string {
	text := map[uint16]string{
		0x6700: "wrong length",
		0x6982: "security status not satisfied: the PIN, the management key or a touch is missing",
		0x6983: "blocked",
		0x6a80: "wrong data",
		0x6a81: "not supported",
		0x6a82: "not found",
		0x6a86: "wrong parameters",
		0x6d00: "unknown command: the firmware is too old",
	}[e.SW]
	if text == "" {
		text = "error"
	}
	return fmt.Sprintf("PIV %s: %s (status %04X)", e.Command, text, e.SW)
}

// WrongPINError is a PIN or PUK that the card refused; Retries is the number of tries left.
type WrongPINError struct {
	Retries int
	PUK     bool // the PUK was wrong, not the PIN
}

func (e *WrongPINError) Error() string {
	what := "PIN"
	if e.PUK {
		what = "PUK"
	}
	return fmt.Sprintf("wrong %s: %d tries left before the %s is blocked", what, e.Retries, what)
}

// ErrPINBlocked is the error for a blocked PIN: only the PUK unblocks it.
var ErrPINBlocked = errors.New("the PIV PIN of the YubiKey is blocked: unblock it with the PUK (ykman piv access unblock-pin)")

// ErrPUKBlocked is the error for a blocked PUK: the PIN can no longer be unblocked.
var ErrPUKBlocked = errors.New("the PIV PUK of the YubiKey is blocked")

// Card is the PIV application on a card.
type Card struct{ t Transmitter }

// Select selects the PIV application.
func Select(t Transmitter) (*Card, error) {
	c := &Card{t: t}
	if _, err := c.command("SELECT", 0x00, insSelect, 0x04, 0x00, aidPIV); err != nil {
		return nil, err
	}
	return c, nil
}

// command sends one command, in a chain when data is longer than 255 bytes, and collects a
// response in parts. It returns the data of the response, without the status word.
func (c *Card) command(name string, cla, ins, p1, p2 byte, data []byte) ([]byte, error) {
	for len(data) > 255 {
		if _, err := c.exchange(name, []byte{cla | 0x10, ins, p1, p2}, data[:255]); err != nil {
			return nil, err
		}
		data = data[255:]
	}
	resp, sw, err := c.transmit([]byte{cla, ins, p1, p2}, data)
	if err != nil {
		return nil, err
	}
	for parts := 0; sw>>8 == 0x61; parts++ {
		if parts == maxParts {
			return nil, fmt.Errorf("PIV %s: the response has more than %d parts", name, maxParts)
		}
		var more []byte
		more, sw, err = c.transmit([]byte{0x00, insGetResponse, 0x00, 0x00}, nil)
		if err != nil {
			return nil, err
		}
		resp = append(resp, more...)
	}
	if sw != 0x9000 {
		return nil, &StatusError{Command: name, SW: sw}
	}
	return resp, nil
}

// exchange sends one APDU and requires status 9000.
func (c *Card) exchange(name string, header, data []byte) ([]byte, error) {
	resp, sw, err := c.transmit(header, data)
	if err != nil {
		return nil, err
	}
	if sw != 0x9000 {
		return nil, &StatusError{Command: name, SW: sw}
	}
	return resp, nil
}

// transmit sends a short APDU: header, then Lc and data when there is data. It sends no Le,
// as Yubico's own tools: a YubiKey sends its response data anyway.
func (c *Card) transmit(header, data []byte) ([]byte, uint16, error) {
	apdu := append([]byte(nil), header...)
	if len(data) > 0 {
		apdu = append(apdu, byte(len(data)))
		apdu = append(apdu, data...)
	}
	defer clear(apdu)
	resp, err := c.t.Transmit(apdu)
	if err != nil {
		return nil, 0, err
	}
	if len(resp) < 2 {
		return nil, 0, errors.New("PIV: a response without a status word")
	}
	n := len(resp) - 2
	return resp[:n], binary.BigEndian.Uint16(resp[n:]), nil
}

// Version is the firmware version of a YubiKey.
type Version struct{ Major, Minor, Patch byte }

func (v Version) String() string { return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch) }

// AtLeast reports whether v is major.minor or newer.
func (v Version) AtLeast(major, minor byte) bool {
	return v.Major > major || v.Major == major && v.Minor >= minor
}

// Version returns the firmware version (Yubico).
func (c *Card) Version() (Version, error) {
	b, err := c.command("GET VERSION", 0x00, insGetVersion, 0x00, 0x00, nil)
	if err != nil {
		return Version{}, err
	}
	if len(b) != 3 {
		return Version{}, fmt.Errorf("PIV GET VERSION: %d bytes, not 3", len(b))
	}
	return Version{b[0], b[1], b[2]}, nil
}

// Serial returns the serial number of the YubiKey (Yubico, firmware 5 and later).
func (c *Card) Serial() (uint32, error) {
	b, err := c.command("GET SERIAL", 0x00, insGetSerial, 0x00, 0x00, nil)
	if err != nil {
		return 0, err
	}
	if len(b) != 4 {
		return 0, fmt.Errorf("PIV GET SERIAL: %d bytes, not 4", len(b))
	}
	return binary.BigEndian.Uint32(b), nil
}

// VerifyPIN verifies the PIV PIN (6 to 8 characters).
func (c *Card) VerifyPIN(pin []byte) error {
	data, err := padPINs(pin)
	if err != nil {
		return err
	}
	defer clear(data)
	_, sw, err := c.transmit([]byte{0x00, insVerify, 0x00, byte(PIN)}, data)
	if err != nil {
		return err
	}
	return pinStatus("VERIFY", PIN, sw)
}

// ChangePIN changes the PIV PIN from old to new. Both have 6 to 8 characters, and a wrong
// old value costs one of its tries.
func (c *Card) ChangePIN(old, new []byte) error { return c.change(PIN, old, new) }

// ChangePUK changes the PIV PUK from old to new, as ChangePIN does for the PIN.
func (c *Card) ChangePUK(old, new []byte) error { return c.change(PUK, old, new) }

func (c *Card) change(ref Slot, old, new []byte) error {
	data, err := padPINs(old, new)
	if err != nil {
		return err
	}
	defer clear(data)
	_, sw, err := c.transmit([]byte{0x00, insChangeRef, 0x00, byte(ref)}, data)
	if err != nil {
		return err
	}
	return pinStatus("CHANGE REFERENCE DATA", ref, sw)
}

// padPINs pads each PIN or PUK with FF to 8 bytes and joins them.
func padPINs(pins ...[]byte) ([]byte, error) {
	data := bytes.Repeat([]byte{0xff}, 8*len(pins))
	for i, p := range pins {
		if len(p) < 6 || len(p) > 8 {
			clear(data)
			return nil, errors.New("a PIV PIN or PUK has 6 to 8 characters")
		}
		copy(data[8*i:], p)
	}
	return data, nil
}

// PINVerified reports whether the PIN is verified in this session, and the tries left.
func (c *Card) PINVerified() (bool, int, error) {
	_, sw, err := c.transmit([]byte{0x00, insVerify, 0x00, byte(PIN)}, nil)
	if err != nil {
		return false, 0, err
	}
	switch err := pinStatus("VERIFY", PIN, sw).(type) {
	case nil:
		return true, 0, nil
	case *WrongPINError:
		return false, err.Retries, nil
	default:
		return false, 0, err
	}
}

// pinStatus maps the status of a command that checks the PIN or the PUK (ref).
func pinStatus(command string, ref Slot, sw uint16) error {
	blocked := ErrPINBlocked
	if ref == PUK {
		blocked = ErrPUKBlocked
	}
	switch {
	case sw == 0x9000:
		return nil
	case sw == 0x6983:
		return blocked
	case sw&0xfff0 == 0x63c0:
		if sw&0x0f == 0 {
			return blocked
		}
		return &WrongPINError{Retries: int(sw & 0x0f), PUK: ref == PUK}
	}
	return &StatusError{Command: command, SW: sw}
}

// Metadata is what the card tells about a slot (Yubico, firmware 5.3 and later).
type Metadata struct {
	Algorithm byte
	PIN       PINPolicy
	Touch     TouchPolicy
	Generated bool   // the card generated the key; false when it was imported
	Public    []byte // an EC key's public point
	Default   bool   // a PIN, PUK or management key still has its default value
}

// Metadata returns the metadata of a slot. A slot without a key gives a StatusError
// with SW 6A82.
func (c *Card) Metadata(slot Slot) (Metadata, error) {
	b, err := c.command("GET METADATA", 0x00, insGetMetadata, 0x00, byte(slot), nil)
	if err != nil {
		return Metadata{}, err
	}
	var m Metadata
	for len(b) > 0 {
		var tag uint16
		var v []byte
		if tag, v, b, err = nextTLV(b); err != nil {
			return Metadata{}, fmt.Errorf("PIV GET METADATA: %w", err)
		}
		switch {
		case tag == 0x01 && len(v) >= 1:
			m.Algorithm = v[0]
		case tag == 0x02 && len(v) == 2:
			m.PIN, m.Touch = PINPolicy(v[0]), TouchPolicy(v[1])
		case tag == 0x03 && len(v) == 1:
			m.Generated = v[0] == 0x01
		case tag == 0x04:
			if m.Public, err = point(v, 0x86); err != nil {
				return Metadata{}, fmt.Errorf("PIV GET METADATA: %w", err)
			}
		case tag == 0x05 && len(v) == 1:
			m.Default = v[0] == 0x01
		}
	}
	return m, nil
}

// AuthenticateManagementKey authenticates with the management key (3DES, AES-128, AES-192
// or AES-256, as the card's metadata names it; 3DES when the card has no metadata), by
// mutual challenge and response: the card proves that it has the key too.
func (c *Card) AuthenticateManagementKey(key []byte) error {
	alg := alg3DES
	if m, err := c.Metadata(ManagementKey); err == nil {
		alg = m.Algorithm
	} else if se, ok := err.(*StatusError); !ok || se.SW != 0x6d00 {
		return err
	}
	var block cipher.Block
	var err error
	switch alg {
	case alg3DES:
		block, err = des.NewTripleDESCipher(key)
	case algAES128, algAES192, algAES256:
		if want := map[byte]int{algAES128: 16, algAES192: 24, algAES256: 32}[alg]; len(key) != want {
			return fmt.Errorf("the management key is AES with %d bytes, not %d", want, len(key))
		}
		block, err = aes.NewCipher(key)
	default:
		return fmt.Errorf("the management key has the unknown algorithm 0x%02x", alg)
	}
	if err != nil {
		return fmt.Errorf("the management key: %w", err)
	}
	bs := block.BlockSize()
	resp, err := c.command("AUTHENTICATE", 0x00, insAuthenticate, alg, byte(ManagementKey), []byte{0x7c, 0x02, 0x80, 0x00})
	if err != nil {
		return err
	}
	witness, err := template(resp, 0x80)
	if err != nil || len(witness) != bs {
		return errors.New("PIV AUTHENTICATE: the card sent no witness")
	}
	decrypted := make([]byte, bs)
	block.Decrypt(decrypted, witness)
	challenge := make([]byte, bs)
	if _, err := rand.Read(challenge); err != nil {
		return err
	}
	expected := make([]byte, bs)
	block.Encrypt(expected, challenge)
	inner := appendTLV(appendTLV(nil, 0x80, decrypted), 0x81, challenge)
	resp, err = c.command("AUTHENTICATE", 0x00, insAuthenticate, alg, byte(ManagementKey), appendTLV(nil, 0x7c, inner))
	if err != nil {
		return err
	}
	answer, err := template(resp, 0x82)
	if err != nil || subtle.ConstantTimeCompare(answer, expected) != 1 {
		return errors.New("PIV AUTHENTICATE: the card does not have the management key")
	}
	return nil
}

// GenerateP384 makes a new P-384 key in slot (the management key must be authenticated)
// and returns its public point. Any key that was in the slot is gone.
func (c *Card) GenerateP384(slot Slot, pin PINPolicy, touch TouchPolicy) ([]byte, error) {
	params := appendTLV(nil, 0x80, []byte{AlgECCP384})
	if pin != PINDefault {
		params = appendTLV(params, 0xaa, []byte{byte(pin)})
	}
	if touch != TouchDefault {
		params = appendTLV(params, 0xab, []byte{byte(touch)})
	}
	resp, err := c.command("GENERATE", 0x00, insGenerate, 0x00, byte(slot), appendTLV(nil, 0xac, params))
	if err != nil {
		return nil, err
	}
	tag, v, rest, err := nextTLV(resp)
	if err != nil || tag != 0x7f49 || len(rest) != 0 {
		return nil, errors.New("PIV GENERATE: no public key in the response")
	}
	return point(v, 0x86)
}

// SignP384 signs a SHA-384 digest with the P-384 key in slot (after the PIN, and a touch
// when the key's policy asks for one) and returns the signature as r || s, 48 bytes each.
func (c *Card) SignP384(slot Slot, digest []byte) ([]byte, error) {
	if len(digest) != P384DigestSize {
		return nil, fmt.Errorf("a P-384 key signs a digest of %d bytes, not %d", P384DigestSize, len(digest))
	}
	der, err := c.authenticate("SIGN", slot, 0x81, digest)
	if err != nil {
		return nil, err
	}
	var sig struct{ R, S *big.Int }
	if rest, err := asn1.Unmarshal(der, &sig); err != nil || len(rest) != 0 {
		return nil, errors.New("PIV SIGN: the signature is not DER")
	}
	if sig.R.Sign() <= 0 || sig.S.Sign() <= 0 || sig.R.BitLen() > 384 || sig.S.BitLen() > 384 {
		return nil, errors.New("PIV SIGN: the signature is out of range")
	}
	raw := make([]byte, 2*P384DigestSize)
	sig.R.FillBytes(raw[:P384DigestSize])
	sig.S.FillBytes(raw[P384DigestSize:])
	return raw, nil
}

// ECDHP384 computes the ECDH shared secret (the x coordinate, 48 bytes) of the P-384 key in
// slot and peer (after the PIN, and a touch when the key's policy asks for one).
func (c *Card) ECDHP384(slot Slot, peer *ecdh.PublicKey) ([]byte, error) {
	if peer.Curve() != ecdh.P384() {
		return nil, errors.New("PIV ECDH: the peer key is not a P-384 key")
	}
	secret, err := c.authenticate("ECDH", slot, 0x85, peer.Bytes())
	if err != nil {
		return nil, err
	}
	if len(secret) != 48 {
		return nil, fmt.Errorf("PIV ECDH: a shared secret of %d bytes, not 48", len(secret))
	}
	return secret, nil
}

// authenticate runs GENERAL AUTHENTICATE with the slot's P-384 key: an empty response
// (tag 82) and the input under tag (81 a digest to sign, 85 a peer point).
func (c *Card) authenticate(name string, slot Slot, tag byte, input []byte) ([]byte, error) {
	inner := appendTLV(appendTLV(nil, 0x82, nil), tag, input)
	resp, err := c.command(name, 0x00, insAuthenticate, AlgECCP384, byte(slot), appendTLV(nil, 0x7c, inner))
	if err != nil {
		return nil, err
	}
	out, err := template(resp, 0x82)
	if err != nil {
		return nil, fmt.Errorf("PIV %s: %w", name, err)
	}
	return out, nil
}

// template returns the value of tag inside the dynamic authentication template (7C).
func template(resp []byte, tag uint16) ([]byte, error) {
	t, v, rest, err := nextTLV(resp)
	if err != nil || t != 0x7c || len(rest) != 0 {
		return nil, errors.New("no dynamic authentication template in the response")
	}
	t, v, rest, err = nextTLV(v)
	if err != nil || t != tag || len(rest) != 0 {
		return nil, fmt.Errorf("no tag %02X in the response", tag)
	}
	return v, nil
}

// point returns the value of tag inside v: an uncompressed P-384 point.
func point(v []byte, tag uint16) ([]byte, error) {
	t, p, rest, err := nextTLV(v)
	if err != nil || t != tag || len(rest) != 0 {
		return nil, errors.New("no public point")
	}
	if len(p) != P384PointSize || p[0] != 0x04 {
		return nil, errors.New("the public key is not an uncompressed P-384 point")
	}
	if _, err := ecdh.P384().NewPublicKey(p); err != nil {
		return nil, fmt.Errorf("the public key is not on P-384: %w", err)
	}
	return append([]byte(nil), p...), nil
}

// nextTLV reads one BER-TLV: a tag of one or two bytes (0x7F49), a length of up to two
// bytes, and the value.
func nextTLV(b []byte) (tag uint16, value, rest []byte, err error) {
	if len(b) < 2 {
		return 0, nil, nil, errors.New("short TLV")
	}
	tag, b = uint16(b[0]), b[1:]
	if tag&0x1f == 0x1f {
		tag, b = tag<<8|uint16(b[0]), b[1:]
		if tag&0x80 != 0 {
			return 0, nil, nil, errors.New("a TLV tag longer than two bytes")
		}
	}
	if len(b) < 1 {
		return 0, nil, nil, errors.New("short TLV")
	}
	n, b := int(b[0]), b[1:]
	switch {
	case n == 0x81 && len(b) >= 1:
		n, b = int(b[0]), b[1:]
	case n == 0x82 && len(b) >= 2:
		n, b = int(binary.BigEndian.Uint16(b)), b[2:]
	case n >= 0x80:
		return 0, nil, nil, errors.New("a TLV length that is not supported")
	}
	if n > len(b) {
		return 0, nil, nil, errors.New("a TLV longer than its data")
	}
	return tag, b[:n], b[n:], nil
}

// appendTLV appends a TLV with a one-byte tag.
func appendTLV(b []byte, tag byte, v []byte) []byte {
	b = append(b, tag)
	switch n := len(v); {
	case n < 0x80:
		b = append(b, byte(n))
	case n < 0x100:
		b = append(b, 0x81, byte(n))
	default:
		b = append(b, 0x82, byte(n>>8), byte(n))
	}
	return append(b, v...)
}
