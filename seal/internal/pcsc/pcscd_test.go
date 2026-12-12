//go:build pcscd

package pcsc

// This test runs against a real pcscd with the virtual reader of vsmartcard (vpcd), which
// takes a card over TCP port 35963. The test is that card: the simulated PIV application.
// Run it on Debian or Ubuntu with
//
//	apt install pcscd vsmartcard-vpcd && pcscd
//	go test -tags pcscd ./seal/internal/pcsc
//
// test/pcscd.sh runs it in a container per release.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha512"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nimblescape/nimble/seal/internal/piv"
	"github.com/nimblescape/nimble/seal/internal/piv/pivsim"
)

func TestRealPCSCD(t *testing.T) {
	sim := pivsim.New()
	var mu sync.Mutex
	conn, err := sim.VPCD("127.0.0.1:35963", &mu)
	if err != nil {
		t.Skipf("no vpcd: %v", err)
	}
	defer conn.Close()
	ctx, err := Open(Socket())
	if err != nil {
		t.Fatal(err)
	}
	defer ctx.Close()
	var reader string
	for range 50 {
		readers, err := ctx.Readers()
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range readers {
			if strings.HasPrefix(r.Name, "Virtual PCD") && r.Present {
				reader = r.Name
			}
		}
		if reader != "" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if reader == "" {
		t.Fatal("pcscd shows no virtual card")
	}
	card, err := ctx.Connect(reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := card.Begin(); err != nil {
		t.Fatal(err)
	}
	p, err := piv.Select(card)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := p.Version(); err != nil || v.String() != "5.7.2" {
		t.Fatalf("version %v, %v", v, err)
	}
	if err := p.AuthenticateManagementKey(piv.DefaultManagementKey); err != nil {
		t.Fatal(err)
	}
	pub, err := p.GenerateP384(piv.Authentication, piv.PINOnce, piv.TouchNever)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.VerifyPIN([]byte("123456")); err != nil {
		t.Fatal(err)
	}
	digest := sha512.Sum384([]byte("data"))
	sig, err := p.SignP384(piv.Authentication, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	ec, _ := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), pub)
	if !ecdsa.Verify(ec, digest[:], new(big.Int).SetBytes(sig[:48]), new(big.Int).SetBytes(sig[48:])) {
		t.Fatal("the signature does not verify")
	}
	// A chain of 600 bytes to the echo instruction of the simulator, and its response in
	// parts (61xx, GET RESPONSE), through pcscd.
	echo := make([]byte, 600)
	for i := range echo {
		echo[i] = byte(i)
	}
	var got []byte
	for rest := echo; len(rest) > 0; {
		n, cla := min(len(rest), 255), byte(0x10)
		if n == len(rest) {
			cla = 0x00
		}
		resp, err := card.Transmit(append([]byte{cla, 0xee, 0, 0, byte(n)}, rest[:n]...))
		if err != nil {
			t.Fatal(err)
		}
		rest = rest[n:]
		for len(rest) == 0 && resp[len(resp)-2] == 0x61 {
			got = append(got, resp[:len(resp)-2]...)
			if resp, err = card.Transmit([]byte{0x00, 0xc0, 0x00, 0x00}); err != nil {
				t.Fatal(err)
			}
		}
		if resp[len(resp)-2] != 0x90 {
			t.Fatalf("status %X", resp[len(resp)-2:])
		}
		if len(rest) == 0 {
			got = append(got, resp[:len(resp)-2]...)
		}
	}
	if string(got) != string(echo) {
		t.Fatalf("echo of 600 bytes came back as %d bytes", len(got))
	}
	if err := card.End(); err != nil {
		t.Fatal(err)
	}
	if err := card.Close(); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if v, _ := sim.Transmit([]byte{0x00, 0x20, 0x00, 0x80}); v[0] != 0x6d {
		t.Fatalf("after Close, the card was not reset: %X", v)
	}
}
