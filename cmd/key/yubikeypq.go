package key

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/nimblescape/nimble/pkg/keys"
	"github.com/nimblescape/nimble/pkg/nimble"
	"github.com/nimblescape/nimble/seal"
)

// yubikeyPQ gives the YubiKey name, plugged in alone, its post-quantum key once, on Linux
// (nimble reaches its PIV part through pcscd): ssh-mldsa87-p384, P-384 in PIV slot 9a,
// ML-DSA-87 sealed with ML-KEM-1024 (FIDO2 hmac-secret) + P-384 (PIV slot 9d). It reports
// whether keys/ changed. Without Linux or pcscd it says why and goes on: the backup's
// Ed25519 key works alone, on every host that takes Ed25519.
func yubikeyPQ(name string) bool {
	if _, err := keys.LoadYubiKeyPQ(name); err == nil {
		nimble.Step("its post-quantum key is in keys/" + keys.KindYubiKeyPQ + "/ already")
		return false
	} else if !errors.Is(err, os.ErrNotExist) {
		nimble.Warn("post-quantum key: " + err.Error() + " — left as it is")
		return false
	}
	if runtime.GOOS != "linux" {
		nimble.Step("no post-quantum key on the YubiKey: nimble makes it on Linux (" + seal.CompositeType + ", PIV through pcscd) — register the YubiKey there too")
		return false
	}
	if !seal.FIDO2Tools() {
		nimble.Warn("no post-quantum key on the YubiKey: it needs the tools of libfido2 (nimble apply)")
		return false
	}
	y, err := seal.OpenYubiKeyPIV(0)
	if err != nil {
		nimble.Warn("no post-quantum key on the YubiKey: " + err.Error() + " (is pcscd running? nimble apply installs it)")
		return false
	}
	defer y.Close()
	k, err := makeYubiKeyPQ(y)
	if err != nil {
		nimble.Warn("no post-quantum key on the YubiKey: " + err.Error())
		return false
	}
	if err := keys.SaveYubiKeyPQ(name, k); err != nil {
		nimble.Warn("post-quantum key: " + err.Error())
		return false
	}
	nimble.Say("added keys/" + keys.KindYubiKeyPQ + "/" + name + ".pub and its record " + name + ".yubikey (the ML-DSA-87 key, sealed for this YubiKey)")
	return true
}

// makeYubiKeyPQ asks what the YubiKey's PIV part needs and makes the key. A PIN or PUK
// that still has its factory value is replaced first: anyone could use it.
func makeYubiKeyPQ(y *seal.YubiKeyPIV) (seal.YubiKeyPQ, error) {
	nimble.Step(fmt.Sprintf("post-quantum key on the YubiKey %d (firmware %s): %s, P-384 in PIV slot 9a, ML-DSA-87 sealed for it with ML-KEM-1024 + P-384 (PIV slot 9d)",
		y.Serial, y.Version, seal.CompositeType))
	used, err := y.UsedSlots()
	if err != nil {
		return seal.YubiKeyPQ{}, err
	}
	if len(used) > 0 {
		nimble.Warn("PIV slot(s) " + strings.Join(used, ", ") + " of this YubiKey hold a key already: a new key replaces it, and the old one is lost for good")
		if !nimble.Confirm("Replace the key(s) in these slots?", false) {
			return seal.YubiKeyPQ{}, errors.New("the PIV slots are kept as they are")
		}
	}
	factoryPIN, factoryPUK, factoryMgmt, err := y.Factory()
	if err != nil {
		return seal.YubiKeyPQ{}, err
	}
	var pin []byte
	if factoryPIN {
		nimble.Step("the YubiKey's PIV PIN is still the factory PIN: choose one")
		if pin, err = newPIVSecret("PIN"); err != nil {
			return seal.YubiKeyPQ{}, err
		}
		if err := y.SetPIN(pin); err != nil {
			return seal.YubiKeyPQ{}, err
		}
	} else {
		s, err := nimble.Secret("The YubiKey's PIV PIN?")
		if err != nil {
			return seal.YubiKeyPQ{}, err
		}
		pin = []byte(s)
	}
	defer clear(pin)
	if factoryPUK {
		nimble.Step("the YubiKey's PIV PUK is still the factory PUK, with which anyone can set a new PIN: choose one and keep it safe, it unblocks the PIN")
		puk, err := newPIVSecret("PUK")
		if err != nil {
			return seal.YubiKeyPQ{}, err
		}
		err = y.SetPUK(puk)
		clear(puk)
		if err != nil {
			return seal.YubiKeyPQ{}, err
		}
	}
	mgmt := seal.DefaultPIVManagementKey()
	if !factoryMgmt {
		s, err := nimble.Secret("The YubiKey's PIV management key (hex)?")
		if err != nil {
			return seal.YubiKeyPQ{}, err
		}
		if mgmt, err = hex.DecodeString(strings.TrimSpace(s)); err != nil {
			return seal.YubiKeyPQ{}, errors.New("the management key is not hex")
		}
	}
	defer clear(mgmt)
	if err := y.VerifyPIN(pin); err != nil { // before the slots change
		return seal.YubiKeyPQ{}, err
	}
	devices, err := seal.FIDO2Devices()
	if err != nil {
		return seal.YubiKeyPQ{}, err
	}
	if len(devices) != 1 {
		return seal.YubiKeyPQ{}, fmt.Errorf("one FIDO2 device must be plugged in, not %d", len(devices))
	}
	return y.CreatePQ(mgmt, pin, func() ([]byte, []byte, error) {
		nimble.Step("the FIDO2 part (ML-KEM-1024 from its hmac-secret): enter the FIDO2 PIN, then touch the YubiKey, twice")
		return seal.NewSSHFIDO2(devices[0])
	})
}

// newPIVSecret asks twice for a new PIV PIN or PUK of 6 to 8 characters.
func newPIVSecret(what string) ([]byte, error) {
	for {
		a, err := nimble.Secret("New PIV " + what + " (6 to 8 characters)?")
		if err != nil {
			return nil, err
		}
		if len(a) < 6 || len(a) > 8 {
			nimble.Warn("a PIV " + what + " has 6 to 8 characters")
			continue
		}
		b, err := nimble.Secret("The new PIV " + what + " again?")
		if err != nil {
			return nil, err
		}
		if a != b {
			nimble.Warn("the two " + what + "s differ")
			continue
		}
		return []byte(a), nil
	}
}
