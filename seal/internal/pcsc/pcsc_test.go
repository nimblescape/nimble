package pcsc

import (
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"path/filepath"
	"testing"

	"github.com/nimblescape/nimble/seal/internal/piv"
	"github.com/nimblescape/nimble/seal/internal/piv/pivsim"
)

// fakePCSCD answers the messages of protocol 4.4 as pcscd does (src/winscard_svc.c of
// pcsc-lite), for one reader with a simulated PIV card.
type fakePCSCD struct {
	minor    uint32
	reader   string
	card     *pivsim.Card // nil: no card in the reader
	resets   int
	txActive bool
	fail     uint32 // rv of every transmit when not 0
}

func (f *fakePCSCD) serve(t *testing.T, conn net.Conn) {
	defer conn.Close()
	for {
		var h [8]byte
		if _, err := io.ReadFull(conn, h[:]); err != nil {
			return
		}
		size, cmd := le.Uint32(h[0:]), le.Uint32(h[4:])
		body := make([]byte, size)
		if _, err := io.ReadFull(conn, body); err != nil {
			return
		}
		var out []byte
		switch cmd {
		case cmdVersion:
			if le.Uint32(body[0:]) != 4 || le.Uint32(body[4:]) != f.minor {
				le.PutUint32(body[8:], 0x8010001E) // SCARD_E_SERVICE_STOPPED
			}
			le.PutUint32(body[0:], 4)
			le.PutUint32(body[4:], f.minor)
			out = body
		case cmdEstablishContext:
			le.PutUint32(body[4:], 0x1234)
			out = body
		case cmdReleaseContext:
			out = body
		case cmdGetReadersState:
			out = make([]byte, maxReaders*readerStateLen)
			copy(out, f.reader)
			if f.card != nil {
				le.PutUint32(out[maxReaderName+4:], statePresent|0x0010)
				atr := []byte{0x3b, 0xfd, 0x13, 0x00}
				copy(out[maxReaderName+12:], atr)
				le.PutUint32(out[maxReaderName+12+maxATR+3:], uint32(len(atr)))
			} else {
				le.PutUint32(out[maxReaderName+4:], 0x0002)
			}
		case cmdConnect:
			o := 4 + maxReaderName
			name := string(body[4 : 4+len(f.reader)])
			switch {
			case name != f.reader || body[4+len(f.reader)] != 0:
				le.PutUint32(body[o+16:], 0x80100009)
			case f.card == nil:
				le.PutUint32(body[o+16:], uint32(ErrNoSmartcard))
			default:
				le.PutUint32(body[o+8:], 0x77)
				le.PutUint32(body[o+12:], protocolT1)
			}
			out = body
		case cmdBeginTransaction:
			f.txActive = true
			out = body
		case cmdEndTransaction:
			f.txActive = false
			out = body
		case cmdDisconnect:
			if le.Uint32(body[4:]) == resetCard {
				f.resets++
				f.card.Reset()
			}
			out = body
		case cmdTransmit:
			apdu := make([]byte, le.Uint32(body[12:]))
			if _, err := io.ReadFull(conn, apdu); err != nil {
				return
			}
			if le.Uint32(body[0:]) != 0x77 || le.Uint32(body[4:]) != protocolT1 {
				t.Errorf("transmit with handle %x protocol %d", le.Uint32(body[0:]), le.Uint32(body[4:]))
			}
			if f.fail != 0 {
				le.PutUint32(body[28:], f.fail)
				out = body
				break
			}
			resp, _ := f.card.Transmit(apdu)
			le.PutUint32(body[24:], uint32(len(resp)))
			out = append(body, resp...)
		default:
			t.Errorf("unknown command %d", cmd)
			return
		}
		if _, err := conn.Write(out); err != nil {
			return
		}
	}
}

func listen(t *testing.T, f *fakePCSCD) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pcscd.comm")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go f.serve(t, conn)
		}
	}()
	return path
}

func TestPIVThroughPCSCD(t *testing.T) {
	sim := pivsim.New()
	f := &fakePCSCD{minor: 4, reader: "Yubico YubiKey OTP+FIDO+CCID 00 00", card: sim}
	ctx, err := Open(listen(t, f))
	if err != nil {
		t.Fatal(err)
	}
	defer ctx.Close()
	readers, err := ctx.Readers()
	if err != nil || len(readers) != 1 || readers[0].Name != f.reader || !readers[0].Present || len(readers[0].ATR) != 4 {
		t.Fatalf("readers %+v, %v", readers, err)
	}
	if _, err := ctx.Connect("Other reader"); err == nil {
		t.Fatal("connected to an unknown reader")
	}
	card, err := ctx.Connect(f.reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := card.Begin(); err != nil || !f.txActive {
		t.Fatalf("begin: %v", err)
	}
	p, err := piv.Select(card)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.AuthenticateManagementKey(piv.DefaultManagementKey); err != nil {
		t.Fatal(err)
	}
	if _, err := p.GenerateP384(piv.Authentication, piv.PINOnce, piv.TouchNever); err != nil {
		t.Fatal(err)
	}
	if err := p.VerifyPIN([]byte("123456")); err != nil {
		t.Fatal(err)
	}
	digest := sha512.Sum384([]byte("data"))
	if _, err := p.SignP384(piv.Authentication, digest[:]); err != nil {
		t.Fatal(err)
	}
	if err := card.End(); err != nil || f.txActive {
		t.Fatalf("end: %v", err)
	}
	if err := card.Close(); err != nil || f.resets != 1 {
		t.Fatalf("close: %v, %d resets", err, f.resets)
	}
	if ok, _, _ := p.PINVerified(); ok {
		t.Fatal("the PIN stayed verified after Close")
	}
}

func TestErrors(t *testing.T) {
	for minor, ok := range map[uint32]bool{3: false, 4: true, 5: true, 6: true, 7: false} {
		ctx, err := Open(listen(t, &fakePCSCD{minor: minor, reader: "Reader"}))
		if (err == nil) != ok {
			t.Fatalf("pcscd with protocol 4.%d: %v", minor, err)
		}
		if ok && ctx.minor != minor {
			t.Fatalf("pcscd with protocol 4.%d: the client agreed 4.%d", minor, ctx.minor)
		}
	}
	f := &fakePCSCD{minor: 4, reader: "Reader"}
	ctx, err := Open(listen(t, f))
	if err != nil {
		t.Fatal(err)
	}
	defer ctx.Close()
	readers, err := ctx.Readers()
	if err != nil || len(readers) != 1 || readers[0].Present || readers[0].ATR != nil {
		t.Fatalf("readers %+v, %v", readers, err)
	}
	if _, err := ctx.Connect("Reader"); !errors.Is(err, ErrNoSmartcard) {
		t.Fatalf("connect without a card: %v", err)
	}
	f.card = pivsim.New()
	card, err := ctx.Connect("Reader")
	if err != nil {
		t.Fatal(err)
	}
	f.fail = uint32(ErrRemovedCard)
	if _, err := card.Transmit([]byte{0, 0xa4, 4, 0}); !errors.Is(err, ErrRemovedCard) {
		t.Fatalf("transmit to a removed card: %v", err)
	}
	if _, err := ctx.Connect(string(make([]byte, 128))); err == nil {
		t.Fatal("connected with a name of 128 bytes")
	}
	if ErrRemovedCard.Error() != "pcscd: the card was removed (0x80100069)" || Error(0x80100099).Error() != "pcscd: error 0x80100099" {
		t.Fatal("error texts")
	}
}

func TestParseReaderStates(t *testing.T) {
	states := make([]byte, 3*readerStateLen)
	copy(states, "A")
	copy(states[2*readerStateLen:], "C") // an empty entry between two readers
	le.PutUint32(states[2*readerStateLen+maxReaderName+4:], statePresent)
	binary.LittleEndian.PutUint32(states[2*readerStateLen+maxReaderName+12+maxATR+3:], 99) // ATR length too long
	r := parseReaderStates(states)
	if len(r) != 2 || r[0].Name != "A" || r[1].Name != "C" || r[0].Present || !r[1].Present || r[1].ATR != nil {
		t.Fatalf("%+v", r)
	}
}
