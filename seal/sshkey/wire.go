// Package sshkey reads and writes the SSH wire format, and holds the public keys and
// signatures of the two composite SSH key types of draft-ietf-sshm-composite-sigs:
// ssh-mldsa87-p384 (ML-DSA-87 + ECDSA P-384) and ssh-mldsa44-ed25519 (ML-DSA-44 + Ed25519).
//
// It has no private keys, no sealing and no hardware code, so that a program that only
// verifies signatures, such as nimble-sudo-confirm, links only this code. Package seal makes
// and seals the private keys and signs with them.
package sshkey

import (
	"encoding/binary"
	"errors"
)

// errShort is the error of a Reader that ran out of data.
var errShort = errors.New("short SSH data")

// AppendString appends an SSH string (RFC 4251, section 5): a 4-byte big-endian length,
// then the bytes.
func AppendString(b, s []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

// Reader reads SSH wire data. The first error sticks: every later read returns a zero value.
type Reader struct {
	b   []byte
	err error
}

// NewReader reads b. The strings it returns share b's memory.
func NewReader(b []byte) *Reader { return &Reader{b: b} }

// Byte reads one byte.
func (r *Reader) Byte() byte {
	if r.err != nil || len(r.b) < 1 {
		r.err = errShort
		return 0
	}
	v := r.b[0]
	r.b = r.b[1:]
	return v
}

// Uint32 reads a 4-byte big-endian number.
func (r *Reader) Uint32() uint32 {
	if r.err != nil || len(r.b) < 4 {
		r.err = errShort
		return 0
	}
	v := binary.BigEndian.Uint32(r.b)
	r.b = r.b[4:]
	return v
}

// Uint64 reads an 8-byte big-endian number.
func (r *Reader) Uint64() uint64 {
	if r.err != nil || len(r.b) < 8 {
		r.err = errShort
		return 0
	}
	v := binary.BigEndian.Uint64(r.b)
	r.b = r.b[8:]
	return v
}

// String reads an SSH string: a 4-byte big-endian length, then that many bytes.
func (r *Reader) String() []byte {
	n := r.Uint32()
	if r.err != nil || uint64(len(r.b)) < uint64(n) {
		r.err = errShort
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

// Err is the first error of the reads.
func (r *Reader) Err() error { return r.err }

// Len is the number of bytes not read yet.
func (r *Reader) Len() int { return len(r.b) }

// Done reports whether all data was read without an error.
func (r *Reader) Done() bool { return r.err == nil && len(r.b) == 0 }
