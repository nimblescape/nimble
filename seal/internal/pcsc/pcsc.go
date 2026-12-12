// Package pcsc is a client of pcscd, the smart card service of pcsc-lite on Linux, in pure
// Go: it talks to pcscd over its Unix socket, with no libpcsclite and no cgo. It speaks
// version 4.4 of the message protocol (src/winscard_msg.h of pcsc-lite), which pcscd 1.9 to
// 2.2 speak, and 4.5 and 4.6 of newer pcscd, which only add commands. It has only what nimble needs:
// the list of readers, a connection to the card of one reader, transactions and APDUs.
//
// Each message is a header (uint32 size of the body, uint32 command) and a body, the C
// struct of the command, all numbers little-endian (pcscd and its clients share one host).
package pcsc

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// DefaultSocket is pcscd's socket on Debian and Ubuntu. PCSCLITE_CSOCK_NAME overrides it,
// as for libpcsclite.
const DefaultSocket = "/run/pcscd/pcscd.comm"

const (
	protocolMajor       = 4
	protocolMinor       = 4 // pcscd 1.9 to 2.2
	protocolMinorNewest = 6 // pcscd 2.3 speaks 4.5, newer pcscd 4.6

	cmdEstablishContext = 0x01
	cmdReleaseContext   = 0x02
	cmdConnect          = 0x04
	cmdDisconnect       = 0x06
	cmdBeginTransaction = 0x07
	cmdEndTransaction   = 0x08
	cmdTransmit         = 0x09
	cmdVersion          = 0x11
	cmdGetReadersState  = 0x12

	scopeUser      = 0x0000
	shareShared    = 0x0002
	protocolT0     = 0x0001
	protocolT1     = 0x0002
	leaveCard      = 0x0000
	resetCard      = 0x0001
	statePresent   = 0x0004
	maxReaderName  = 128
	maxATR         = 33
	maxReaders     = 16                                     // PCSCLITE_MAX_READERS_CONTEXTS
	readerStateLen = maxReaderName + 3*4 + maxATR + 3 + 2*4 // READER_STATE, 3 bytes of padding
	pciLength      = 16                                     // sizeof(SCARD_IO_REQUEST) of a 64-bit client
	maxResponse    = 65536 + 2                              // an extended APDU response and its status
	maxCommand     = 4 + 3 + 65536 + 3                      // MAX_BUFFER_SIZE_EXTENDED without Le
	callTimeout    = 60 * time.Second                       // a touch waits up to 15 s on a YubiKey
)

// Error is an error code of pcscd (SCARD_E_…, SCARD_W_…).
type Error uint32

// Error codes that callers check.
const (
	ErrNoSmartcard      Error = 0x8010000C
	ErrSharingViolation Error = 0x8010000B
	ErrNoReaders        Error = 0x8010002E
	ErrRemovedCard      Error = 0x80100069
	ErrResetCard        Error = 0x80100068
)

const errServiceStopped Error = 0x8010001E

var errorText = map[Error]string{
	0x80100001:          "internal error",
	0x80100003:          "invalid handle",
	0x80100004:          "invalid parameter",
	0x80100006:          "not enough memory",
	0x80100008:          "insufficient buffer",
	0x80100009:          "unknown reader",
	0x8010000A:          "timeout",
	ErrSharingViolation: "another program uses the card",
	ErrNoSmartcard:      "no card in the reader",
	0x8010000F:          "the card does not support the protocol",
	0x80100016:          "no transaction",
	0x80100017:          "the reader is not available",
	0x8010001D:          "the smart card service is not running",
	ErrNoReaders:        "no reader",
	0x80100066:          "the card does not answer",
	ErrResetCard:        "the card was reset",
	ErrRemovedCard:      "the card was removed",
}

func (e Error) Error() string {
	if t, ok := errorText[e]; ok {
		return fmt.Sprintf("pcscd: %s (0x%08X)", t, uint32(e))
	}
	return fmt.Sprintf("pcscd: error 0x%08X", uint32(e))
}

func check(rv uint32) error {
	if rv != 0 {
		return Error(rv)
	}
	return nil
}

// Socket is the path of pcscd's socket: PCSCLITE_CSOCK_NAME or DefaultSocket.
func Socket() string {
	if s := os.Getenv("PCSCLITE_CSOCK_NAME"); s != "" {
		return s
	}
	return DefaultSocket
}

// Context is a connection to pcscd with a context of the user scope. It is safe for one
// goroutine at a time per call: a mutex orders the messages.
type Context struct {
	mu    sync.Mutex
	conn  net.Conn
	ctx   uint32
	minor uint32 // the minor version of the protocol
}

// Open connects to pcscd at socket, agrees the protocol version and establishes a context.
func Open(socket string) (*Context, error) {
	conn, err := net.Dial("unix", socket)
	if err != nil {
		return nil, fmt.Errorf("the smart card service pcscd (%s): %w", socket, err)
	}
	c := &Context{conn: conn}
	if err := c.open(); err != nil {
		conn.Close()
		return nil, err
	}
	return c, nil
}

// open agrees the protocol version as libpcsclite does: it offers 4.4, and when pcscd
// refuses it and names 4.5 or 4.6, it offers that version. These versions have the same
// messages for the commands of this package; they only add commands.
func (c *Context) open() error {
	minor := uint32(protocolMinor)
	for {
		var ver [12]byte
		le.PutUint32(ver[0:], protocolMajor)
		le.PutUint32(ver[4:], minor)
		if err := c.call(cmdVersion, ver[:], ver[:]); err != nil {
			return err
		}
		err := check(le.Uint32(ver[8:]))
		if err == nil {
			c.minor = minor
			break
		}
		major, server := le.Uint32(ver[0:]), le.Uint32(ver[4:])
		if err != errServiceStopped || major != protocolMajor || server == minor || server < protocolMinor || server > protocolMinorNewest {
			return fmt.Errorf("pcscd speaks protocol %d.%d, nimble %d.%d to %d.%d: %w", major, server, protocolMajor, protocolMinor, protocolMajor, protocolMinorNewest, err)
		}
		minor = server
	}
	var est [12]byte
	le.PutUint32(est[0:], scopeUser)
	if err := c.call(cmdEstablishContext, est[:], est[:]); err != nil {
		return err
	}
	if err := check(le.Uint32(est[8:])); err != nil {
		return err
	}
	c.ctx = le.Uint32(est[4:])
	return nil
}

var le = binary.LittleEndian

// call sends one message and reads the answer into answer, which has the size that the
// command's struct has. The caller holds no lock.
func (c *Context) call(cmd uint32, body, answer []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.callLocked(cmd, body, nil, answer)
}

// callLocked sends header, body and extra (the APDU of a transmit) and reads answer.
func (c *Context) callLocked(cmd uint32, body, extra, answer []byte) error {
	if err := c.conn.SetDeadline(time.Now().Add(callTimeout)); err != nil {
		return err
	}
	msg := make([]byte, 8, 8+len(body)+len(extra))
	le.PutUint32(msg[0:], uint32(len(body)))
	le.PutUint32(msg[4:], cmd)
	msg = append(append(msg, body...), extra...)
	if _, err := c.conn.Write(msg); err != nil {
		return fmt.Errorf("pcscd: %w", err)
	}
	if _, err := io.ReadFull(c.conn, answer); err != nil {
		return fmt.Errorf("pcscd: %w", err)
	}
	return nil
}

// Close releases the context and closes the connection.
func (c *Context) Close() error {
	var rel [8]byte
	le.PutUint32(rel[0:], c.ctx)
	err := c.call(cmdReleaseContext, rel[:], rel[:])
	if err == nil {
		err = check(le.Uint32(rel[4:]))
	}
	return errors.Join(err, c.conn.Close())
}

// Reader is a card reader that pcscd knows.
type Reader struct {
	Name    string
	Present bool   // a card is in the reader
	ATR     []byte // the card's answer to reset, when present
}

// Readers lists the readers.
func (c *Context) Readers() ([]Reader, error) {
	states := make([]byte, maxReaders*readerStateLen)
	if err := c.call(cmdGetReadersState, nil, states); err != nil {
		return nil, err
	}
	return parseReaderStates(states), nil
}

// parseReaderStates reads the READER_STATE array: name, event counter, state, sharing, ATR
// (33 bytes, 3 bytes of padding), ATR length and protocol.
func parseReaderStates(states []byte) []Reader {
	var readers []Reader
	for i := 0; i+readerStateLen <= len(states); i += readerStateLen {
		s := states[i : i+readerStateLen]
		name, _, _ := bytes.Cut(s[:maxReaderName], []byte{0})
		if len(name) == 0 {
			continue
		}
		r := Reader{Name: string(name), Present: le.Uint32(s[maxReaderName+4:])&statePresent != 0}
		atr := s[maxReaderName+12 : maxReaderName+12+maxATR]
		if n := le.Uint32(s[maxReaderName+12+maxATR+3:]); r.Present && n <= maxATR {
			r.ATR = append([]byte(nil), atr[:n]...)
		}
		readers = append(readers, r)
	}
	return readers
}

// Card is a connection to the card in one reader, in shared mode.
type Card struct {
	c        *Context
	handle   uint32
	protocol uint32
}

// Connect connects to the card in the reader named name, with T=0 or T=1.
func (c *Context) Connect(name string) (*Card, error) {
	if len(name) >= maxReaderName {
		return nil, fmt.Errorf("pcscd: the reader name %q is too long", name)
	}
	var con [4 + maxReaderName + 5*4]byte
	le.PutUint32(con[0:], c.ctx)
	copy(con[4:], name)
	o := 4 + maxReaderName
	le.PutUint32(con[o:], shareShared)
	le.PutUint32(con[o+4:], protocolT0|protocolT1)
	if err := c.call(cmdConnect, con[:], con[:]); err != nil {
		return nil, err
	}
	if err := check(le.Uint32(con[o+16:])); err != nil {
		return nil, err
	}
	return &Card{c: c, handle: le.Uint32(con[o+8:]), protocol: le.Uint32(con[o+12:])}, nil
}

// Begin starts a transaction: no other program reaches the card until End. pcscd waits
// while another program holds a transaction.
func (k *Card) Begin() error {
	var b [8]byte
	le.PutUint32(b[0:], k.handle)
	if err := k.c.call(cmdBeginTransaction, b[:], b[:]); err != nil {
		return err
	}
	return check(le.Uint32(b[4:]))
}

// End ends the transaction and leaves the card as it is.
func (k *Card) End() error {
	var e [12]byte
	le.PutUint32(e[0:], k.handle)
	le.PutUint32(e[4:], leaveCard)
	if err := k.c.call(cmdEndTransaction, e[:], e[:]); err != nil {
		return err
	}
	return check(le.Uint32(e[8:]))
}

// Close disconnects and resets the card, so that a verified PIN does not stay valid for
// other programs.
func (k *Card) Close() error {
	var d [12]byte
	le.PutUint32(d[0:], k.handle)
	le.PutUint32(d[4:], resetCard)
	if err := k.c.call(cmdDisconnect, d[:], d[:]); err != nil {
		return err
	}
	return check(le.Uint32(d[8:]))
}

// Transmit sends one APDU and returns the card's response with its two status bytes.
func (k *Card) Transmit(apdu []byte) ([]byte, error) {
	if len(apdu) > maxCommand {
		return nil, fmt.Errorf("pcscd: an APDU of %d bytes is too long", len(apdu))
	}
	var t [32]byte
	le.PutUint32(t[0:], k.handle)
	le.PutUint32(t[4:], k.protocol)
	le.PutUint32(t[8:], pciLength)
	le.PutUint32(t[12:], uint32(len(apdu)))
	le.PutUint32(t[16:], k.protocol)
	le.PutUint32(t[20:], pciLength)
	le.PutUint32(t[24:], maxResponse)
	c := k.c
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.callLocked(cmdTransmit, t[:], apdu, t[:]); err != nil {
		return nil, err
	}
	if err := check(le.Uint32(t[28:])); err != nil {
		return nil, err // pcscd sends no data after an error
	}
	n := le.Uint32(t[24:])
	if n < 2 || n > maxResponse {
		return nil, fmt.Errorf("pcscd: a response of %d bytes", n)
	}
	resp := make([]byte, n)
	if _, err := io.ReadFull(c.conn, resp); err != nil {
		return nil, fmt.Errorf("pcscd: %w", err)
	}
	return resp, nil
}
