// Package pivsim is a simulated YubiKey PIV application for tests: it answers the APDUs
// that package piv sends, with real P-384 keys and a real management key, as a YubiKey does
// (Yubico's PIV documentation). Only tests import it.
package pivsim

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// Key is a P-384 key in a slot.
type Key struct {
	Private *ecdsa.PrivateKey
	PIN     byte // PIN policy: 1 never, 2 once, 3 always
	Touch   byte // touch policy: 1 never, 2 always, 3 cached
}

// Card is the simulated PIV application. Set its fields before the first APDU.
type Card struct {
	Version  [3]byte
	Serial   uint32
	PIN      []byte
	PUK      []byte
	PUKTries int
	Retries  int
	MgmtAlg  byte   // 0x03 3DES or 0x0a AES-192
	MgmtKey  []byte // 24 bytes
	Keys     map[byte]*Key
	Chunk    int         // the largest response part; 256 when 0
	Touch    func() bool // called for each touch a key needs; nil touches always
	Touches  int         // the touches the keys needed
	Commands int         // the APDUs the card got

	selected bool
	verified bool
	mgmtOK   bool
	witness  []byte
	chain    []byte
	pending  []byte
}

// New returns a card as a new YubiKey with firmware 5.7: PIN 123456 and PUK 12345678,
// three tries each, the default AES-192 management key, no keys.
func New() *Card {
	return &Card{
		Version:  [3]byte{5, 7, 2},
		Serial:   12345678,
		PIN:      []byte("123456"),
		PUK:      []byte("12345678"),
		PUKTries: 3,
		Retries:  3,
		MgmtAlg:  0x0a,
		MgmtKey:  bytes.Repeat([]byte{1, 2, 3, 4, 5, 6, 7, 8}, 3),
		Keys:     map[byte]*Key{},
	}
}

// Reset ends the session, as a reset of the card: the application is no longer selected,
// and the PIN and the management key are no longer verified.
func (c *Card) Reset() {
	c.selected, c.verified, c.mgmtOK, c.witness, c.chain, c.pending = false, false, false, nil, nil, nil
}

const (
	swOK          = 0x9000
	swWrongLength = 0x6700
	swSecurity    = 0x6982
	swBlocked     = 0x6983
	swWrongData   = 0x6a80
	swNotFound    = 0x6a82
	swWrongP1P2   = 0x6a86
	swUnknownINS  = 0x6d00
	swUnknownCLA  = 0x6e00
)

// Transmit answers one APDU.
func (c *Card) Transmit(apdu []byte) ([]byte, error) {
	c.Commands++
	if len(apdu) < 4 {
		return sw(nil, swWrongLength), nil
	}
	cla, ins, p1, p2 := apdu[0], apdu[1], apdu[2], apdu[3]
	var data []byte
	switch body := apdu[4:]; {
	case len(body) == 0:
	case len(body) == 1: // Le only
	case int(body[0]) == len(body)-1:
		data = body[1:]
	case int(body[0]) == len(body)-2: // data and Le
		data = body[1 : len(body)-1]
	default:
		return sw(nil, swWrongLength), nil
	}
	if ins == 0xc0 {
		return c.respond(nil), nil
	}
	c.pending = nil
	switch cla {
	case 0x10:
		c.chain = append(c.chain, data...)
		return sw(nil, swOK), nil
	case 0x00:
		data = append(c.chain, data...)
		c.chain = nil
	default:
		return sw(nil, swUnknownCLA), nil
	}
	if ins == 0xa4 {
		if p1 != 0x04 || !bytes.HasPrefix([]byte{0xa0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00}, data) || len(data) < 5 {
			return sw(nil, swNotFound), nil
		}
		c.Reset()
		c.selected = true
		return c.respond([]byte{0x61, 0x02, 0x4f, 0x00}), nil
	}
	if !c.selected {
		return sw(nil, swUnknownINS), nil
	}
	out, status := c.command(ins, p1, p2, data)
	if status != swOK {
		return sw(nil, status), nil
	}
	return c.respond(out), nil
}

// respond returns the next part of a response: 61xx while more parts follow.
func (c *Card) respond(out []byte) []byte {
	if out != nil {
		c.pending = out
	}
	chunk := c.Chunk
	if chunk == 0 {
		chunk = 256
	}
	part := c.pending
	if len(part) <= chunk {
		c.pending = nil
		return sw(part, swOK)
	}
	part, c.pending = part[:chunk], c.pending[chunk:]
	rest := len(c.pending)
	if rest > 255 {
		rest = 0
	}
	return sw(part, 0x6100|uint16(rest))
}

func sw(data []byte, status uint16) []byte {
	return binary.BigEndian.AppendUint16(append([]byte(nil), data...), status)
}

func (c *Card) command(ins, p1, p2 byte, data []byte) ([]byte, uint16) {
	switch ins {
	case 0xfd:
		return c.Version[:], swOK
	case 0xf8:
		return binary.BigEndian.AppendUint32(nil, c.Serial), swOK
	case 0x20:
		return nil, c.verify(p2, data)
	case 0x24:
		return nil, c.change(p2, data)
	case 0xf7:
		return c.metadata(p2)
	case 0x47:
		return c.generate(p2, data)
	case 0x87:
		if p2 == 0x9b {
			return c.mgmt(p1, data)
		}
		return c.use(p1, p2, data)
	case 0xee: // echo, for the tests of chains
		return data, swOK
	}
	return nil, swUnknownINS
}

func (c *Card) verify(p2 byte, data []byte) uint16 {
	if p2 != 0x80 {
		return swNotFound
	}
	if c.Retries == 0 {
		return swBlocked
	}
	if len(data) == 0 {
		if c.verified {
			return swOK
		}
		return 0x63c0 | uint16(c.Retries)
	}
	if len(data) != 8 {
		return swWrongLength
	}
	pin := bytes.TrimRight(data, "\xff")
	if !bytes.Equal(pin, c.PIN) {
		c.Retries--
		c.verified = false
		return 0x63c0 | uint16(c.Retries)
	}
	c.Retries, c.verified = 3, true
	return swOK
}

// change is CHANGE REFERENCE DATA of the PIN (0x80) or the PUK (0x81): the old and the new
// value, each padded with FF to 8 bytes. A wrong old value costs a try; the PIN change does
// not verify the PIN.
func (c *Card) change(p2 byte, data []byte) uint16 {
	value, tries := &c.PIN, &c.Retries
	switch p2 {
	case 0x80:
	case 0x81:
		value, tries = &c.PUK, &c.PUKTries
	default:
		return swNotFound
	}
	if *tries == 0 {
		return swBlocked
	}
	if len(data) != 16 {
		return swWrongLength
	}
	if !bytes.Equal(bytes.TrimRight(data[:8], "\xff"), *value) {
		*tries--
		return 0x63c0 | uint16(*tries)
	}
	*value, *tries = bytes.Clone(bytes.TrimRight(data[8:], "\xff")), 3
	return swOK
}

func (c *Card) metadata(slot byte) ([]byte, uint16) {
	if c.Version[0] < 5 || c.Version[0] == 5 && c.Version[1] < 3 {
		return nil, swUnknownINS
	}
	switch slot {
	case 0x80:
		def := byte(0)
		if bytes.Equal(c.PIN, []byte("123456")) {
			def = 1
		}
		return cat(tlv(0x01, []byte{0xff}), tlv(0x05, []byte{def}), tlv(0x06, []byte{3, byte(c.Retries)})), swOK
	case 0x81:
		def := byte(0)
		if bytes.Equal(c.PUK, []byte("12345678")) {
			def = 1
		}
		return cat(tlv(0x01, []byte{0xff}), tlv(0x05, []byte{def}), tlv(0x06, []byte{3, byte(c.PUKTries)})), swOK
	case 0x9b:
		def := byte(0)
		if bytes.Equal(c.MgmtKey, bytes.Repeat([]byte{1, 2, 3, 4, 5, 6, 7, 8}, 3)) {
			def = 1
		}
		return cat(tlv(0x01, []byte{c.MgmtAlg}), tlv(0x02, []byte{0, 1}), tlv(0x05, []byte{def})), swOK
	}
	k := c.Keys[slot]
	if k == nil {
		return nil, swNotFound
	}
	pub, _ := k.Private.PublicKey.Bytes()
	return cat(tlv(0x01, []byte{0x14}), tlv(0x02, []byte{k.PIN, k.Touch}), tlv(0x03, []byte{1}), tlv(0x04, tlv(0x86, pub))), swOK
}

func (c *Card) block() (cipher.Block, error) {
	if c.MgmtAlg == 0x03 {
		return des.NewTripleDESCipher(c.MgmtKey)
	}
	return aes.NewCipher(c.MgmtKey)
}

func (c *Card) mgmt(alg byte, data []byte) ([]byte, uint16) {
	if alg != c.MgmtAlg {
		return nil, swWrongP1P2
	}
	block, err := c.block()
	if err != nil {
		return nil, swWrongData
	}
	bs := block.BlockSize()
	inner, ok := untlv(data, 0x7c)
	if !ok {
		return nil, swWrongData
	}
	if bytes.Equal(inner, []byte{0x80, 0x00}) { // step 1: the card's witness
		c.mgmtOK = false
		c.witness = make([]byte, bs)
		rand.Read(c.witness)
		enc := make([]byte, bs)
		block.Encrypt(enc, c.witness)
		return tlv(0x7c, tlv(0x80, enc)), swOK
	}
	w, rest, ok := next(inner, 0x80) // step 2: the decrypted witness and the host's challenge
	if !ok || c.witness == nil {
		return nil, swWrongData
	}
	ch, rest, ok := next(rest, 0x81)
	if !ok || len(rest) != 0 || len(ch) != bs {
		return nil, swWrongData
	}
	good := bytes.Equal(w, c.witness)
	c.witness = nil
	if !good {
		return nil, swSecurity
	}
	c.mgmtOK = true
	enc := make([]byte, bs)
	block.Encrypt(enc, ch)
	return tlv(0x7c, tlv(0x82, enc)), swOK
}

func (c *Card) generate(slot byte, data []byte) ([]byte, uint16) {
	if !c.mgmtOK {
		return nil, swSecurity
	}
	params, ok := untlv(data, 0xac)
	if !ok {
		return nil, swWrongData
	}
	k := &Key{PIN: 2, Touch: 1}
	for len(params) > 0 {
		if len(params) < 3 || params[1] != 1 {
			return nil, swWrongData
		}
		switch params[0] {
		case 0x80:
			if params[2] != 0x14 {
				return nil, swWrongData
			}
		case 0xaa:
			if params[2] != 0 {
				k.PIN = params[2]
			}
		case 0xab:
			if params[2] != 0 {
				k.Touch = params[2]
			}
		default:
			return nil, swWrongData
		}
		params = params[3:]
	}
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, swWrongData
	}
	k.Private = priv
	c.Keys[slot] = k
	pub, _ := priv.PublicKey.Bytes()
	return tlv2(0x7f49, tlv(0x86, pub)), swOK
}

func (c *Card) use(alg, slot byte, data []byte) ([]byte, uint16) {
	k := c.Keys[slot]
	if k == nil {
		return nil, swNotFound
	}
	if alg != 0x14 {
		return nil, swWrongP1P2
	}
	inner, ok := untlv(data, 0x7c)
	if !ok {
		return nil, swWrongData
	}
	empty, rest, ok := next(inner, 0x82)
	if !ok || len(empty) != 0 || len(rest) < 2 {
		return nil, swWrongData
	}
	if k.PIN != 1 && !c.verified {
		return nil, swSecurity
	}
	if k.Touch != 1 {
		c.Touches++
		if c.Touch != nil && !c.Touch() {
			return nil, swSecurity
		}
	}
	if k.PIN == 3 {
		c.verified = false
	}
	switch rest[0] {
	case 0x81:
		digest, end, ok := next(rest, 0x81)
		if !ok || len(end) != 0 || len(digest) != 48 {
			return nil, swWrongData
		}
		sig, err := ecdsa.SignASN1(rand.Reader, k.Private, digest)
		if err != nil {
			return nil, swWrongData
		}
		return tlv(0x7c, tlv(0x82, sig)), swOK
	case 0x85:
		p, end, ok := next(rest, 0x85)
		if !ok || len(end) != 0 {
			return nil, swWrongData
		}
		peer, err := ecdh.P384().NewPublicKey(p)
		if err != nil {
			return nil, swWrongData
		}
		priv, err := k.Private.ECDH()
		if err != nil {
			return nil, swWrongData
		}
		secret, err := priv.ECDH(peer)
		if err != nil {
			return nil, swWrongData
		}
		return tlv(0x7c, tlv(0x82, secret)), swOK
	}
	return nil, swWrongData
}

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func tlv(tag byte, v []byte) []byte { return append(length([]byte{tag}, len(v)), v...) }

func tlv2(tag uint16, v []byte) []byte {
	return append(length([]byte{byte(tag >> 8), byte(tag)}, len(v)), v...)
}

func length(b []byte, n int) []byte {
	switch {
	case n < 0x80:
		return append(b, byte(n))
	case n < 0x100:
		return append(b, 0x81, byte(n))
	}
	return append(b, 0x82, byte(n>>8), byte(n))
}

// next reads one TLV with a one-byte tag, which must be tag.
func next(b []byte, tag byte) (value, rest []byte, ok bool) {
	if len(b) < 2 || b[0] != tag {
		return nil, nil, false
	}
	n, b := int(b[1]), b[2:]
	switch {
	case n == 0x81 && len(b) >= 1:
		n, b = int(b[0]), b[1:]
	case n == 0x82 && len(b) >= 2:
		n, b = int(binary.BigEndian.Uint16(b)), b[2:]
	case n >= 0x80:
		return nil, nil, false
	}
	if n > len(b) {
		return nil, nil, false
	}
	return b[:n], b[n:], true
}

func untlv(b []byte, tag byte) ([]byte, bool) {
	v, rest, ok := next(b, tag)
	return v, ok && len(rest) == 0
}

// VPCD connects the card to vsmartcard's virtual reader (vpcd, in pcscd) at addr, usually
// 127.0.0.1:35963, and answers it until the connection ends: every message is a 2-byte
// length and the data; one byte is a command (0 power off, 1 power on, 2 reset, 4 ATR),
// more bytes are an APDU. It returns when vpcd has asked for the ATR, so pcscd knows the
// card. mu orders the card's use with the test's.
func (c *Card) VPCD(addr string, mu *sync.Mutex) (io.Closer, error) {
	var conn net.Conn
	var err error
	for range 50 {
		if conn, err = net.Dial("tcp", addr); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		return nil, err
	}
	ready := make(chan struct{})
	var once sync.Once
	go func() {
		for {
			var n [2]byte
			if _, err := io.ReadFull(conn, n[:]); err != nil {
				return
			}
			msg := make([]byte, binary.BigEndian.Uint16(n[:]))
			if _, err := io.ReadFull(conn, msg); err != nil {
				return
			}
			var out []byte
			mu.Lock()
			switch {
			case len(msg) == 1 && msg[0] == 4:
				out = []byte{0x3b, 0xfd, 0x13, 0x00, 0x00, 0x81, 0x31, 0xfe, 0x15, 0x80, 0x73, 0xc0, 0x21, 0xc0, 0x57, 0x59, 0x75, 0x62, 0x69, 0x4b, 0x65, 0x79, 0x40}
			case len(msg) == 1:
				c.Reset()
			default:
				out, _ = c.Transmit(msg)
			}
			mu.Unlock()
			if out != nil {
				conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
				if len(msg) == 1 {
					once.Do(func() { close(ready) })
				}
			}
		}
	}()
	select {
	case <-ready:
		return conn, nil
	case <-time.After(10 * time.Second):
		conn.Close()
		return nil, errors.New("vpcd did not ask the card for its ATR")
	}
}
