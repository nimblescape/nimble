package seal

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"github.com/nimblescape/nimble/seal/internal/piv"
	"github.com/nimblescape/nimble/seal/internal/piv/pivsim"
	"github.com/nimblescape/nimble/seal/sshkey"
)

func TestYubiKeyPQ(t *testing.T) {
	sim := pivsim.New()
	c, err := piv.Select(sim)
	if err != nil {
		t.Fatal(err)
	}
	if used, err := usedSlots(c); err != nil || len(used) != 0 {
		t.Fatalf("used slots of a new YubiKey: %v, %v", used, err)
	}
	hmac, cred := random(32), []byte("credential")
	pin := []byte("123456")
	if _, err := createYubiKeyPQ(c, sim.Serial, bytes.Repeat([]byte{9}, 24), pin, cred, hmac); err == nil {
		t.Fatal("made a key with a wrong management key")
	}
	k, err := createYubiKeyPQ(c, sim.Serial, piv.DefaultManagementKey, pin, cred, hmac)
	if err != nil {
		t.Fatal(err)
	}
	if used, err := usedSlots(c); err != nil || len(used) != 2 || !bytes.Equal(used[piv.Authentication], k.P384Public) || !bytes.Equal(used[piv.KeyManagement], k.SealerPublic) {
		t.Fatalf("used slots after the key: %v", err)
	}
	if m, _ := c.Metadata(piv.Authentication); m.PIN != piv.PINOnce || m.Touch != piv.TouchAlways {
		t.Fatalf("slot 9a policies: PIN %d, touch %d", m.PIN, m.Touch)
	}
	if m, _ := c.Metadata(piv.KeyManagement); m.PIN != piv.PINOnce || m.Touch != piv.TouchNever {
		t.Fatalf("slot 9d policies: PIN %d, touch %d", m.PIN, m.Touch)
	}

	// the record survives JSON and still signs, in a new session (the YubiKey was reset)
	b, err := json.Marshal(k)
	if err != nil {
		t.Fatal(err)
	}
	var k2 YubiKeyPQ
	if err := json.Unmarshal(b, &k2); err != nil || k2.Check() != nil {
		t.Fatalf("the record from JSON: %v", err)
	}
	sim.Reset()
	c, _ = piv.Select(sim)
	touches := sim.Touches
	data := []byte("session id and the user auth request")
	sig, err := signYubiKeyPQ(c, k2, pin, hmac, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := k.Public().Verify(data, sig); err != nil {
		t.Fatal(err)
	}
	if sim.Touches != touches+1 {
		t.Fatalf("%d touches for one signature", sim.Touches-touches)
	}

	// what refuses to sign
	var wrong *piv.WrongPINError
	sim.Reset()
	c, _ = piv.Select(sim)
	if _, err := signYubiKeyPQ(c, k, []byte("654321"), hmac, data); !errors.As(err, &wrong) {
		t.Fatalf("a wrong PIN: %v", err)
	}
	if _, err := signYubiKeyPQ(c, k, pin, random(32), data); err == nil {
		t.Fatal("signed with another hmac-secret")
	}
	sim.Touch = func() bool { return false }
	if _, err := signYubiKeyPQ(c, k, pin, hmac, data); err == nil {
		t.Fatal("signed without a touch")
	}
	sim.Touch = nil
	// slot 9a got another key: the record no longer fits this YubiKey
	c.AuthenticateManagementKey(piv.DefaultManagementKey)
	c.GenerateP384(piv.Authentication, piv.PINOnce, piv.TouchAlways)
	if _, err := signYubiKeyPQ(c, k, pin, hmac, data); err == nil {
		t.Fatal("signed with a replaced slot 9a")
	}
	bad := k
	bad.SealedMLDSA = bad.SealedMLDSA[1:]
	if bad.Check() == nil {
		t.Fatal("a short sealed seed passed the check")
	}
}

func TestYubiKeyMLDSA44Ed25519(t *testing.T) {
	sim := pivsim.New()
	c, err := piv.Select(sim)
	if err != nil {
		t.Fatal(err)
	}
	hmac, pin := random(32), []byte("123456")
	pq, err := createYubiKeyPQ(c, sim.Serial, piv.DefaultManagementKey, pin, []byte("credential"), hmac)
	if err != nil {
		t.Fatal(err)
	}
	sim.Reset()
	c, _ = piv.Select(sim)
	if _, err := createYubiKeyMLDSA44(c, pq, pin, random(32)); err == nil {
		t.Fatal("made a key with another hmac-secret")
	}
	k, err := createYubiKeyMLDSA44(c, pq, pin, hmac)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k.KEMPublic, pq.KEMPublic) || !bytes.Equal(k.SealerPublic, pq.SealerPublic) || !bytes.Equal(k.Credential, pq.Credential) || k.Serial != pq.Serial {
		t.Fatal("the key is not sealed for the YubiKey's sealing key")
	}
	if len(k.Sealed) != SealedYubiKeyMLDSA44Ed25519Size || SealedYubiKeyMLDSA44Ed25519Size != 1745 {
		t.Fatalf("a sealed key of %d bytes", len(k.Sealed))
	}

	// the record survives JSON and signs in a new session, with no touch of PIV
	b, err := json.Marshal(k)
	if err != nil {
		t.Fatal(err)
	}
	var k2 YubiKeyMLDSA44Ed25519
	if err := json.Unmarshal(b, &k2); err != nil || k2.Check() != nil {
		t.Fatalf("the record from JSON: %v", err)
	}
	sim.Reset()
	c, _ = piv.Select(sim)
	touches := sim.Touches
	data := []byte("session id and the user auth request")
	sig, err := signYubiKeyMLDSA44(c, k2, pin, hmac, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := k.Public().Verify(data, sig); err != nil {
		t.Fatal(err)
	}
	if sim.Touches != touches {
		t.Fatalf("%d touches of PIV for one signature", sim.Touches-touches)
	}

	// what refuses to sign
	var wrong *piv.WrongPINError
	sim.Reset()
	c, _ = piv.Select(sim)
	if _, err := signYubiKeyMLDSA44(c, k, []byte("654321"), hmac, data); !errors.As(err, &wrong) {
		t.Fatalf("a wrong PIN: %v", err)
	}
	if _, err := signYubiKeyMLDSA44(c, k, pin, random(32), data); err == nil {
		t.Fatal("signed with another hmac-secret")
	}
	bad := k
	bad.Sealed = bytes.Clone(k.Sealed)
	bad.Sealed[EncSize] ^= 1
	if _, err := signYubiKeyMLDSA44(c, bad, pin, hmac, data); err == nil {
		t.Fatal("signed with a changed sealed key")
	}
	bad = k
	bad.PublicKey = joinMLDSA44Ed25519(sshkey.MLDSA44Ed25519Key{MLDSA: k.Public().MLDSA, Ed25519: pq.KEMPublic[:32]})
	if _, err := signYubiKeyMLDSA44(c, bad, pin, hmac, data); err == nil {
		t.Fatal("signed for another public key")
	}
	bad = k
	bad.Sealed = bad.Sealed[1:]
	if bad.Check() == nil {
		t.Fatal("a short sealed key passed the check")
	}
	// slot 9d got another key: the record no longer fits this YubiKey
	c.AuthenticateManagementKey(piv.DefaultManagementKey)
	c.GenerateP384(piv.KeyManagement, piv.PINOnce, piv.TouchNever)
	if _, err := signYubiKeyMLDSA44(c, k, pin, hmac, data); err == nil {
		t.Fatal("signed with a replaced slot 9d")
	}
}
