//go:build pcscd

package seal

// The post-quantum ssh key of a YubiKey through a real pcscd, with the simulated YubiKey in
// vsmartcard's virtual reader (see seal/internal/pcsc/pcscd_test.go and test/pcscd.sh).

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nimblescape/nimble/seal/internal/pcsc"
	"github.com/nimblescape/nimble/seal/internal/piv/pivsim"
)

// waitForCard waits until pcscd shows the virtual card: it polls its readers.
func waitForCard(t *testing.T) {
	ctx, err := pcsc.Open(pcsc.Socket())
	if err != nil {
		t.Fatal(err)
	}
	defer ctx.Close()
	for range 50 {
		readers, err := ctx.Readers()
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range readers {
			if strings.HasPrefix(r.Name, "Virtual PCD") && r.Present {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("pcscd shows no virtual card")
}

func TestYubiKeyPQThroughPCSCD(t *testing.T) {
	sim := pivsim.New()
	var mu sync.Mutex
	conn, err := sim.VPCD("127.0.0.1:35963", &mu)
	if err != nil {
		t.Skipf("no vpcd: %v", err)
	}
	defer conn.Close()
	isYubiKey := yubikeyReader
	yubikeyReader = func(name string) bool { return isYubiKey(name) || strings.HasPrefix(name, "Virtual PCD") }
	defer func() { yubikeyReader = isYubiKey }()
	waitForCard(t)

	if _, err := OpenYubiKeyPIV(sim.Serial + 1); err == nil {
		t.Fatal("opened a YubiKey with another serial number")
	}
	y, err := OpenYubiKeyPIV(0)
	if err != nil {
		t.Fatal(err)
	}
	if y.Serial != sim.Serial || y.Version.String() != "5.7.2" {
		t.Fatalf("serial %d, version %s", y.Serial, y.Version)
	}
	if pin, puk, mgmt, err := y.Factory(); err != nil || !pin || !puk || !mgmt {
		t.Fatalf("Factory of a new YubiKey = %v %v %v %v", pin, puk, mgmt, err)
	}
	pin := []byte("24681357")
	if err := y.SetPIN(pin); err != nil {
		t.Fatal(err)
	}
	if err := y.SetPUK([]byte("13572468")); err != nil {
		t.Fatal(err)
	}
	if pin, puk, mgmt, err := y.Factory(); err != nil || pin || puk || !mgmt {
		t.Fatalf("Factory after the new PIN and PUK = %v %v %v %v", pin, puk, mgmt, err)
	}
	if used, err := y.UsedSlots(); err != nil || len(used) != 0 {
		t.Fatalf("UsedSlots of a new YubiKey = %v %v", used, err)
	}
	if err := y.VerifyPIN(pin); err != nil {
		t.Fatal(err)
	}
	hmac := random(32)
	fido2 := func() ([]byte, []byte, error) { return []byte("credential"), append([]byte(nil), hmac...), nil }
	k, err := y.CreatePQ(DefaultPIVManagementKey(), pin, fido2)
	if err != nil {
		t.Fatal(err)
	}
	if used, err := y.UsedSlots(); err != nil || strings.Join(used, " ") != "9a 9d" {
		t.Fatalf("UsedSlots after the key = %v %v", used, err)
	}
	if err := y.Close(); err != nil {
		t.Fatal(err)
	}

	y, err = OpenYubiKeyPIV(sim.Serial)
	if err != nil {
		t.Fatal(err)
	}
	defer y.Close()
	data := []byte("session id and the user auth request")
	sig, err := y.SignPQ(k, pin, func([]byte) ([]byte, error) { return append([]byte(nil), hmac...), nil }, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := k.Public().Verify(data, sig); err != nil {
		t.Fatal(err)
	}

	// the ssh-mldsa44-ed25519 key, sealed for the same sealing key
	hmacOf := func([]byte) ([]byte, error) { return append([]byte(nil), hmac...), nil }
	k44, err := y.CreateMLDSA44Ed25519(k, pin, hmacOf)
	if err != nil {
		t.Fatal(err)
	}
	if sig, err = y.SignMLDSA44Ed25519(k44, pin, hmacOf, data); err != nil {
		t.Fatal(err)
	}
	if err := k44.Public().Verify(data, sig); err != nil {
		t.Fatal(err)
	}
	k44.Serial++
	if _, err := y.SignMLDSA44Ed25519(k44, pin, hmacOf, data); err == nil {
		t.Fatal("signed with the key of another YubiKey")
	}
}
