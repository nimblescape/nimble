package seal

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mldsa"
	"testing"

	"github.com/nimblescape/nimble/seal/internal/piv"
	"github.com/nimblescape/nimble/seal/internal/piv/pivsim"
)

// simSlot9d is a simulated YubiKey with a P-384 key in slot 9d and the PIN verified.
func simSlot9d(t *testing.T) (*pivsim.Card, slotExchanger) {
	t.Helper()
	sim := pivsim.New()
	c, err := piv.Select(sim)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.AuthenticateManagementKey(piv.DefaultManagementKey); err != nil {
		t.Fatal(err)
	}
	point, err := c.GenerateP384(piv.KeyManagement, piv.PINOnce, piv.TouchNever)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.VerifyPIN([]byte("123456")); err != nil {
		t.Fatal(err)
	}
	pub, err := ecdh.P384().NewPublicKey(point)
	if err != nil {
		t.Fatal(err)
	}
	return sim, slotExchanger{public: pub, agree: func(peer *ecdh.PublicKey) ([]byte, error) {
		return c.ECDHP384(piv.KeyManagement, peer)
	}}
}

func TestSealMLDSASeed(t *testing.T) {
	_, slot := simSlot9d(t)
	hmac := random(32)
	dk, err := yubikeyKEM(hmac)
	if err != nil {
		t.Fatal(err)
	}
	pq, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	seed := pq.Bytes()
	blob := []byte("the ssh public key blob")
	sealed, err := sealMLDSASeed(dk.EncapsulationKey().Bytes(), slot.public.Bytes(), blob, seed)
	if err != nil {
		t.Fatal(err)
	}
	if len(sealed) != SealedMLDSASize {
		t.Fatalf("sealed seed of %d bytes, not %d", len(sealed), SealedMLDSASize)
	}
	got, err := openMLDSASeed(dk, slot, blob, sealed)
	if err != nil || !bytes.Equal(got, seed) {
		t.Fatalf("open: %v", err)
	}

	// The same hmac-secret derives the same ML-KEM-1024 key.
	if again, _ := yubikeyKEM(hmac); !bytes.Equal(again.EncapsulationKey().Bytes(), dk.EncapsulationKey().Bytes()) {
		t.Fatal("the ML-KEM-1024 key of one hmac-secret differs")
	}

	// Each half is needed, and the seal opens only for its own key blob.
	otherKEM, _ := yubikeyKEM(random(32))
	if _, err := openMLDSASeed(otherKEM, slot, blob, sealed); err == nil {
		t.Fatal("opened with another hmac-secret")
	}
	_, otherSlot := simSlot9d(t)
	otherSlot.public = slot.public // as if the card were the right one: its key agreement differs
	if _, err := openMLDSASeed(dk, otherSlot, blob, sealed); err == nil {
		t.Fatal("opened with another YubiKey's slot 9d")
	}
	if _, err := openMLDSASeed(dk, slot, []byte("another key blob"), sealed); err == nil {
		t.Fatal("opened for another key blob")
	}
	for _, i := range []int{0, 1600, EncSize, SealedMLDSASize - 1} {
		bad := bytes.Clone(sealed)
		bad[i] ^= 1
		if _, err := openMLDSASeed(dk, slot, blob, bad); err == nil {
			t.Fatalf("opened with byte %d changed", i)
		}
	}
	if _, err := openMLDSASeed(dk, slot, blob, sealed[1:]); err == nil {
		t.Fatal("opened a short seal")
	}
	if _, err := yubikeyKEM(random(31)); err == nil {
		t.Fatal("derived from an hmac-secret of 31 bytes")
	}
}
