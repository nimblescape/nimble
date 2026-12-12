package prompt

import (
	"errors"
	"io"
	"syscall"
	"unicode"
	"unicode/utf8"
)

// keyKind is the kind of one key that a prompt reads.
type keyKind int

const (
	keyNone keyKind = iota // a key that no prompt uses
	keyRune                // a printable character
	keyEnter
	keyCancel // Esc, Ctrl+C, Ctrl+D or the end of the input
	keyBackspace
	keyDelete
	keyClear // Ctrl+U
	keyLeft
	keyRight
	keyUp
	keyDown
	keyHome
	keyEnd
	keyPageUp
	keyPageDown
)

type key struct {
	kind keyKind
	r    rune
}

// keyReader turns the bytes of the input into keys.
//
// A terminal sends the bytes of one key in one write, and a read in raw mode returns them
// together. So an Esc byte at the end of a read is the Esc key, and an Esc byte with more
// bytes after it starts the sequence of a key such as an arrow.
type keyReader struct {
	in      io.Reader
	buf     []byte
	err     error
	afterCR bool // the last key was Enter from a carriage return
}

// next returns the next key. The end of the input and the error EIO, which a terminal gives
// after a hangup, are keyCancel. Any other read error is returned.
func (r *keyReader) next() (key, error) {
	for {
		if len(r.buf) > 0 {
			k, n, more := decode(r.buf)
			if !more || r.err != nil {
				if more {
					n, k = len(r.buf), key{kind: keyNone} // a part of a sequence before the end
				}
				r.buf = r.buf[n:]
				if r.skipLF(k) || k.kind == keyNone {
					continue
				}
				return k, nil
			}
		}
		if r.err != nil {
			if errors.Is(r.err, io.EOF) || errors.Is(r.err, syscall.EIO) {
				return key{kind: keyCancel}, nil
			}
			return key{}, r.err
		}
		var chunk [256]byte
		n, err := r.in.Read(chunk[:])
		r.buf = append(r.buf, chunk[:n]...)
		r.err = err
	}
}

// skipLF reports whether k is the line feed of a carriage return and line feed pair, which
// is one Enter.
func (r *keyReader) skipLF(k key) bool {
	skip := r.afterCR && k.kind == keyEnter && k.r == '\n'
	r.afterCR = k.kind == keyEnter && k.r == '\r'
	return skip
}

// decode returns the first key of b and its length. more is true when b ends inside the
// bytes of a key.
func decode(b []byte) (k key, n int, more bool) {
	c := b[0]
	switch {
	case c == '\r' || c == '\n':
		return key{kind: keyEnter, r: rune(c)}, 1, false
	case c == 0x03 || c == 0x04: // Ctrl+C, Ctrl+D
		return key{kind: keyCancel}, 1, false
	case c == 0x7f || c == 0x08: // Backspace, Ctrl+H
		return key{kind: keyBackspace}, 1, false
	case c == 0x01: // Ctrl+A
		return key{kind: keyHome}, 1, false
	case c == 0x05: // Ctrl+E
		return key{kind: keyEnd}, 1, false
	case c == 0x15: // Ctrl+U
		return key{kind: keyClear}, 1, false
	case c == 0x1b:
		return decodeEscape(b)
	case c < 0x20:
		return key{kind: keyNone}, 1, false
	}
	if !utf8.FullRune(b) {
		return key{}, 0, true
	}
	r, size := utf8.DecodeRune(b)
	if r == utf8.RuneError || isControl(r) {
		return key{kind: keyNone}, size, false
	}
	return key{kind: keyRune, r: r}, size, false
}

// decodeEscape decodes the bytes that start with Esc: the Esc key alone, a control sequence
// (Esc [), or a key of the keypad (Esc O).
func decodeEscape(b []byte) (key, int, bool) {
	if len(b) == 1 || b[1] == 0x1b {
		return key{kind: keyCancel}, 1, false
	}
	switch b[1] {
	case '[':
		i := 2
		for i < len(b) && b[i] >= 0x20 && b[i] <= 0x3f {
			i++
		}
		if i == len(b) {
			return key{}, 0, true
		}
		if b[i] < 0x40 || b[i] > 0x7e {
			return key{kind: keyNone}, i, false
		}
		return key{kind: csiKey(string(b[2:i]), b[i])}, i + 1, false
	case 'O':
		if len(b) < 3 {
			return key{}, 0, true
		}
		return key{kind: finalKey(b[2])}, 3, false
	}
	return key{kind: keyNone}, 2, false // Alt with a key
}

// csiKey maps a control sequence to a key. Modifiers such as Shift do not change the key.
func csiKey(params string, final byte) keyKind {
	if final != '~' {
		return finalKey(final)
	}
	first := params
	for i := 0; i < len(params); i++ {
		if params[i] == ';' {
			first = params[:i]
			break
		}
	}
	switch first {
	case "1", "7":
		return keyHome
	case "4", "8":
		return keyEnd
	case "3":
		return keyDelete
	case "5":
		return keyPageUp
	case "6":
		return keyPageDown
	}
	return keyNone
}

func finalKey(final byte) keyKind {
	switch final {
	case 'A':
		return keyUp
	case 'B':
		return keyDown
	case 'C':
		return keyRight
	case 'D':
		return keyLeft
	case 'H':
		return keyHome
	case 'F':
		return keyEnd
	}
	return keyNone
}

func isControl(r rune) bool { return unicode.IsControl(r) }
