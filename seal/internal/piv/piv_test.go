package piv_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"math/big"
	"testing"

	"github.com/nimblescape/nimble/seal/internal/piv"
	"github.com/nimblescape/nimble/seal/internal/piv/pivsim"
)

func selected(t *testing.T, sim *pivsim.Card) *piv.Card {
	t.Helper()
	c, err := piv.Select(sim)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestVersionSerial(t *testing.T) {
	sim := pivsim.New()
	c := selected(t, sim)
	v, err := c.Version()
	if err != nil || v != (piv.Version{Major: 5, Minor: 7, Patch: 2}) || !v.AtLeast(5, 3) || v.AtLeast(5, 8) || v.String() != "5.7.2" {
		t.Fatalf("version %v, %v", v, err)
	}
	if s, err := c.Serial(); err != nil || s != 12345678 {
		t.Fatalf("serial %d, %v", s, err)
	}
}

func TestSelectNeeded(t *testing.T) {
	sim := pivsim.New()
	c := selected(t, sim)
	sim.Reset()
	var se *piv.StatusError
	if _, err := c.Version(); !errors.As(err, &se) || se.SW != 0x6d00 {
		t.Fatalf("a card without the PIV application selected answered %v", err)
	}
}

func TestPIN(t *testing.T) {
	sim := pivsim.New()
	c := selected(t, sim)
	if ok, n, err := c.PINVerified(); ok || n != 3 || err != nil {
		t.Fatalf("PINVerified = %v %d %v before the PIN", ok, n, err)
	}
	if err := c.VerifyPIN([]byte("12345")); err == nil {
		t.Fatal("a PIN of 5 characters was sent")
	}
	var wrong *piv.WrongPINError
	if err := c.VerifyPIN([]byte("654321")); !errors.As(err, &wrong) || wrong.Retries != 2 {
		t.Fatalf("wrong PIN: %v", err)
	}
	if err := c.VerifyPIN([]byte("123456")); err != nil {
		t.Fatal(err)
	}
	if ok, _, err := c.PINVerified(); !ok || err != nil {
		t.Fatalf("PINVerified = %v %v after the PIN", ok, err)
	}
	for range 3 {
		c.VerifyPIN([]byte("000000"))
	}
	if err := c.VerifyPIN([]byte("123456")); !errors.Is(err, piv.ErrPINBlocked) {
		t.Fatalf("a blocked PIN: %v", err)
	}
	if _, _, err := c.PINVerified(); !errors.Is(err, piv.ErrPINBlocked) {
		t.Fatalf("PINVerified of a blocked PIN: %v", err)
	}
}

func TestChangePINAndPUK(t *testing.T) {
	sim := pivsim.New()
	c := selected(t, sim)
	for _, ref := range []piv.Slot{piv.PIN, piv.PUK} {
		if m, err := c.Metadata(ref); err != nil || !m.Default {
			t.Fatalf("metadata of %02x of a new card: %+v %v, want the default", byte(ref), m, err)
		}
	}
	if err := c.ChangePIN([]byte(piv.DefaultPIN), []byte("12345")); err == nil {
		t.Fatal("a new PIN of 5 characters was sent")
	}
	var wrong *piv.WrongPINError
	if err := c.ChangePIN([]byte("654321"), []byte("24681357")); !errors.As(err, &wrong) || wrong.Retries != 2 || wrong.PUK {
		t.Fatalf("a wrong old PIN: %v", err)
	}
	if err := c.ChangePIN([]byte(piv.DefaultPIN), []byte("24681357")); err != nil {
		t.Fatal(err)
	}
	if err := c.VerifyPIN([]byte(piv.DefaultPIN)); !errors.As(err, &wrong) {
		t.Fatalf("the old PIN after the change: %v", err)
	}
	if err := c.VerifyPIN([]byte("24681357")); err != nil {
		t.Fatalf("the new PIN: %v", err)
	}
	if err := c.ChangePUK([]byte("87654321"), []byte("13572468")); !errors.As(err, &wrong) || wrong.Retries != 2 || !wrong.PUK {
		t.Fatalf("a wrong old PUK: %v", err)
	}
	if err := c.ChangePUK([]byte(piv.DefaultPUK), []byte("13572468")); err != nil {
		t.Fatal(err)
	}
	for _, ref := range []piv.Slot{piv.PIN, piv.PUK} {
		if m, err := c.Metadata(ref); err != nil || m.Default {
			t.Fatalf("metadata of %02x after the change: %+v %v", byte(ref), m, err)
		}
	}
	for range 3 {
		c.ChangePUK([]byte("00000000"), []byte("11111111"))
	}
	if err := c.ChangePUK([]byte("13572468"), []byte("11111111")); !errors.Is(err, piv.ErrPUKBlocked) {
		t.Fatalf("a blocked PUK: %v", err)
	}
}

func TestManagementKey(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version [3]byte
		alg     byte
	}{
		{"AES-192, firmware 5.7", [3]byte{5, 7, 2}, 0x0a},
		{"3DES, firmware 5.4", [3]byte{5, 4, 3}, 0x03},
		{"3DES, firmware 5.2 without metadata", [3]byte{5, 2, 7}, 0x03},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sim := pivsim.New()
			sim.Version, sim.MgmtAlg = tc.version, tc.alg
			c := selected(t, sim)
			if err := c.AuthenticateManagementKey(bytes.Repeat([]byte{9}, 24)); err == nil {
				t.Fatal("a wrong management key authenticated")
			}
			if err := c.AuthenticateManagementKey(piv.DefaultManagementKey); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestGenerateSignECDH(t *testing.T) {
	for _, chunk := range []int{0, 16} { // 16: responses come in parts (61xx)
		sim := pivsim.New()
		sim.Chunk = chunk
		c := selected(t, sim)
		var se *piv.StatusError
		if _, err := c.GenerateP384(piv.Authentication, piv.PINOnce, piv.TouchAlways); !errors.As(err, &se) || se.SW != 0x6982 {
			t.Fatalf("generated without the management key: %v", err)
		}
		if err := c.AuthenticateManagementKey(piv.DefaultManagementKey); err != nil {
			t.Fatal(err)
		}
		pub9a, err := c.GenerateP384(piv.Authentication, piv.PINOnce, piv.TouchAlways)
		if err != nil {
			t.Fatal(err)
		}
		pub9d, err := c.GenerateP384(piv.KeyManagement, piv.PINOnce, piv.TouchNever)
		if err != nil {
			t.Fatal(err)
		}
		m, err := c.Metadata(piv.Authentication)
		if err != nil || m.Algorithm != piv.AlgECCP384 || m.PIN != piv.PINOnce || m.Touch != piv.TouchAlways || !m.Generated || !bytes.Equal(m.Public, pub9a) {
			t.Fatalf("metadata %+v, %v", m, err)
		}
		if _, err := c.Metadata(0x9c); !errors.As(err, &se) || se.SW != 0x6a82 {
			t.Fatalf("metadata of an empty slot: %v", err)
		}

		digest := sha512.Sum384([]byte("data"))
		if _, err := c.SignP384(piv.Authentication, digest[:]); !errors.As(err, &se) || se.SW != 0x6982 {
			t.Fatalf("signed without the PIN: %v", err)
		}
		if err := c.VerifyPIN([]byte("123456")); err != nil {
			t.Fatal(err)
		}
		sig, err := c.SignP384(piv.Authentication, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		ec, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), pub9a)
		if err != nil {
			t.Fatal(err)
		}
		if !ecdsa.Verify(ec, digest[:], new(big.Int).SetBytes(sig[:48]), new(big.Int).SetBytes(sig[48:])) {
			t.Fatal("the signature does not verify")
		}
		if sim.Touches != 1 {
			t.Fatalf("%d touches for one signature with touch policy always", sim.Touches)
		}
		if _, err := c.SignP384(piv.Authentication, digest[:47]); err == nil {
			t.Fatal("signed a digest of 47 bytes")
		}

		eph, _ := ecdh.P384().GenerateKey(rand.Reader)
		secret, err := c.ECDHP384(piv.KeyManagement, eph.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		card, _ := ecdh.P384().NewPublicKey(pub9d)
		want, _ := eph.ECDH(card)
		if !bytes.Equal(secret, want) {
			t.Fatal("the shared secret differs")
		}
		x25519, _ := ecdh.X25519().GenerateKey(rand.Reader)
		if _, err := c.ECDHP384(piv.KeyManagement, x25519.PublicKey()); err == nil {
			t.Fatal("ECDH with an X25519 key")
		}
	}
}

func TestTouchTimeout(t *testing.T) {
	sim := pivsim.New()
	sim.Touch = func() bool { return false }
	c := selected(t, sim)
	c.AuthenticateManagementKey(piv.DefaultManagementKey)
	if _, err := c.GenerateP384(piv.Authentication, piv.PINOnce, piv.TouchAlways); err != nil {
		t.Fatal(err)
	}
	c.VerifyPIN([]byte("123456"))
	digest := sha512.Sum384([]byte("data"))
	if _, err := c.SignP384(piv.Authentication, digest[:]); err == nil {
		t.Fatal("signed without a touch")
	}
}

func TestChains(t *testing.T) {
	sim := pivsim.New()
	sim.Chunk = 100
	c := selected(t, sim)
	data := make([]byte, 700)
	rand.Read(data)
	before := sim.Commands
	got, err := piv.Exchange(c, 0xee, data)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("echo of 700 bytes: %d bytes, %v", len(got), err)
	}
	// 700 bytes: 3 commands (255, 255, 190), then 6 more parts of 100 bytes.
	if n := sim.Commands - before; n != 3+6 {
		t.Fatalf("%d APDUs for 700 bytes there and back", n)
	}
}

// garbage answers every APDU with the same response.
type garbage []byte

func (g garbage) Transmit([]byte) ([]byte, error) { return g, nil }

func FuzzResponses(f *testing.F) {
	f.Add([]byte{0x90, 0x00})
	f.Add([]byte{0x7c, 0x03, 0x82, 0x01, 0x00, 0x90, 0x00})
	f.Add([]byte{0x7f, 0x49, 0x82, 0xff, 0xff, 0x90, 0x00})
	f.Add([]byte{0x01, 0x81, 0x14, 0x90, 0x00})
	f.Add([]byte{0x63, 0xc0})
	f.Add([]byte{0x61, 0x00})
	f.Fuzz(func(t *testing.T, resp []byte) {
		c, err := piv.Select(garbage(resp))
		if err != nil {
			return
		}
		digest := make([]byte, 48)
		eph, _ := ecdh.P384().GenerateKey(rand.Reader)
		c.Version()
		c.Serial()
		c.VerifyPIN([]byte("123456"))
		c.PINVerified()
		c.Metadata(piv.Authentication)
		c.AuthenticateManagementKey(piv.DefaultManagementKey)
		c.GenerateP384(piv.Authentication, piv.PINOnce, piv.TouchAlways)
		c.SignP384(piv.Authentication, digest)
		c.ECDHP384(piv.KeyManagement, eph.PublicKey())
	})
}
