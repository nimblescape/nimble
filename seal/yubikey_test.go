package seal

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"github.com/nimblescape/nimble/seal/internal/piv"
	"github.com/nimblescape/nimble/seal/internal/piv/pivsim"
)

func TestYubiKeyPQ(t *testing.T) {
	sim := pivsim.New()
	c, err := piv.Select(sim)
	if err != nil {
		t.Fatal(err)
	}
	if used, err := UsedSlots(c); err != nil || len(used) != 0 {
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
	if used, err := UsedSlots(c); err != nil || len(used) != 2 || !bytes.Equal(used[piv.Authentication], k.P384Public) || !bytes.Equal(used[piv.KeyManagement], k.SealerPublic) {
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
