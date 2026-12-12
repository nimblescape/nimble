package key

import (
	"bytes"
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

// yubikeyPQ gives the YubiKey name, plugged in alone, its post-quantum keys once each, on
// Linux (nimble reaches its PIV part through pcscd):
//   - ssh-mldsa87-p384: P-384 in PIV slot 9a, ML-DSA-87 sealed with ML-KEM-1024 (FIDO2
//     hmac-secret) + P-384 (PIV slot 9d), in keys/yubikey-pq/;
//   - ssh-mldsa44-ed25519: ML-DSA-44 + Ed25519, made by nimble and sealed for the same
//     ML-KEM-1024 + P-384 sealing key, in keys/yubikey-mldsa44-ed25519/.
//
// When it makes both in one run, the PIV PIN and the hmac-secret are asked for once. It
// reports whether keys/ changed. Without Linux or pcscd it says why and goes on: the
// backup's Ed25519 key works alone, on every host that takes Ed25519.
func yubikeyPQ(name string) bool {
	pq, errPQ := keys.LoadYubiKeyPQ(name)
	_, err44 := keys.LoadYubiKeyMLDSA44(name)
	for kind, err := range map[string]error{keys.KindYubiKeyPQ: errPQ, keys.KindYubiKeyMLDSA44: err44} {
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			nimble.Warn("post-quantum key keys/" + kind + "/" + name + ": " + err.Error() + " — left as it is")
			return false
		}
	}
	switch {
	case errPQ == nil && err44 == nil:
		nimble.Step("its post-quantum keys are in keys/" + keys.KindYubiKeyPQ + "/ and keys/" + keys.KindYubiKeyMLDSA44 + "/ already")
		return false
	case errPQ != nil && err44 == nil: // its sealing key went with the ssh-mldsa87-p384 key
		nimble.Warn("keys/" + keys.KindYubiKeyMLDSA44 + "/" + name + " has no " + seal.CompositeType + " key next to it in keys/" +
			keys.KindYubiKeyPQ + "/: nimble key remove " + keys.KindYubiKeyMLDSA44 + "/" + name + ", then again")
		return false
	case runtime.GOOS != "linux":
		nimble.Step("no post-quantum keys on the YubiKey: nimble makes them on Linux (" + seal.CompositeType + " and " +
			seal.MLDSA44Ed25519Type + ", PIV through pcscd) — register the YubiKey there too")
		return false
	case !seal.FIDO2Tools():
		nimble.Warn("no post-quantum keys on the YubiKey: they need the tools of libfido2 (nimble apply)")
		return false
	}
	serial := uint32(0) // the only YubiKey plugged in
	if errPQ == nil {
		serial = pq.Key.Serial
	}
	y, err := seal.OpenYubiKeyPIV(serial)
	if err != nil {
		nimble.Warn("no post-quantum key on the YubiKey: " + err.Error() + " (is pcscd running? nimble apply installs it)")
		return false
	}
	defer y.Close()
	changed := false
	var pin, secret []byte
	defer func() { clear(pin); clear(secret) }()
	hmac := func(cred []byte) ([]byte, error) {
		nimble.Step("the FIDO2 part (ML-KEM-1024 from its hmac-secret): enter the FIDO2 PIN, then touch the YubiKey when it blinks")
		return seal.SSHHMACSecret(cred)
	}
	if errPQ != nil {
		k, p, s, err := makeYubiKeyPQ(y)
		if err != nil {
			nimble.Warn("no post-quantum key on the YubiKey: " + err.Error())
			return false
		}
		pin, secret = p, s
		if err := keys.SaveYubiKeyPQ(name, k); err != nil {
			nimble.Warn("post-quantum key: " + err.Error())
			return false
		}
		nimble.Say("added keys/" + keys.KindYubiKeyPQ + "/" + name + ".pub and its record " + name + ".yubikey (" +
			seal.CompositeType + ": the ML-DSA-87 key, sealed for this YubiKey)")
		pq, changed = keys.YubiKeyPQ{Name: name, Key: k}, true
		hmac = func([]byte) ([]byte, error) { return bytes.Clone(secret), nil }
	} else {
		s, err := nimble.Secret("The YubiKey's PIV PIN?")
		if err != nil {
			nimble.Warn("no " + seal.MLDSA44Ed25519Type + " key on the YubiKey: " + err.Error())
			return false
		}
		pin = []byte(s)
	}
	nimble.Step(fmt.Sprintf("post-quantum key on the YubiKey %d: %s, ML-DSA-44 + Ed25519 sealed for it with ML-KEM-1024 + P-384 (PIV slot 9d)",
		y.Serial, seal.MLDSA44Ed25519Type))
	k, err := y.CreateMLDSA44Ed25519(pq.Key, pin, hmac)
	if err != nil {
		nimble.Warn("no " + seal.MLDSA44Ed25519Type + " key on the YubiKey: " + err.Error())
		return changed
	}
	if err := keys.SaveYubiKeyMLDSA44(name, k); err != nil {
		nimble.Warn(seal.MLDSA44Ed25519Type + " key: " + err.Error())
		return changed
	}
	nimble.Say("added keys/" + keys.KindYubiKeyMLDSA44 + "/" + name + ".pub and its record " + name + ".yubikey (" +
		seal.MLDSA44Ed25519Type + ": the ML-DSA-44 + Ed25519 key, sealed for this YubiKey)")
	return true
}

// makeYubiKeyPQ asks what the YubiKey's PIV part needs and makes the ssh-mldsa87-p384 key.
// A PIN or PUK that still has its factory value is replaced first: anyone could use it. It
// also returns the PIV PIN and the hmac-secret, for the ssh-mldsa44-ed25519 key of the same
// run; the caller clears them.
func makeYubiKeyPQ(y *seal.YubiKeyPIV) (_ seal.YubiKeyPQ, pin, secret []byte, err error) {
	defer func() {
		if err != nil {
			clear(pin)
			clear(secret)
			pin, secret = nil, nil
		}
	}()
	nimble.Step(fmt.Sprintf("post-quantum key on the YubiKey %d (firmware %s): %s, P-384 in PIV slot 9a, ML-DSA-87 sealed for it with ML-KEM-1024 + P-384 (PIV slot 9d)",
		y.Serial, y.Version, seal.CompositeType))
	used, err := y.UsedSlots()
	if err != nil {
		return seal.YubiKeyPQ{}, nil, nil, err
	}
	if len(used) > 0 {
		nimble.Warn("PIV slot(s) " + strings.Join(used, ", ") + " of this YubiKey hold a key already: a new key replaces it, and the old one is lost for good")
		if !nimble.Confirm("Replace the key(s) in these slots?", false) {
			return seal.YubiKeyPQ{}, nil, nil, errors.New("the PIV slots are kept as they are")
		}
	}
	factoryPIN, factoryPUK, factoryMgmt, err := y.Factory()
	if err != nil {
		return seal.YubiKeyPQ{}, nil, nil, err
	}
	if factoryPIN {
		nimble.Step("the YubiKey's PIV PIN is still the factory PIN: choose one")
		if pin, err = newPIVSecret("PIN"); err != nil {
			return seal.YubiKeyPQ{}, nil, nil, err
		}
		if err = y.SetPIN(pin); err != nil {
			return seal.YubiKeyPQ{}, pin, nil, err
		}
	} else {
		s, err := nimble.Secret("The YubiKey's PIV PIN?")
		if err != nil {
			return seal.YubiKeyPQ{}, nil, nil, err
		}
		pin = []byte(s)
	}
	if factoryPUK {
		nimble.Step("the YubiKey's PIV PUK is still the factory PUK, with which anyone can set a new PIN: choose one and keep it safe, it unblocks the PIN")
		puk, err := newPIVSecret("PUK")
		if err != nil {
			return seal.YubiKeyPQ{}, pin, nil, err
		}
		err = y.SetPUK(puk)
		clear(puk)
		if err != nil {
			return seal.YubiKeyPQ{}, pin, nil, err
		}
	}
	mgmt := seal.DefaultPIVManagementKey()
	if !factoryMgmt {
		s, err := nimble.Secret("The YubiKey's PIV management key (hex)?")
		if err != nil {
			return seal.YubiKeyPQ{}, pin, nil, err
		}
		if mgmt, err = hex.DecodeString(strings.TrimSpace(s)); err != nil {
			return seal.YubiKeyPQ{}, pin, nil, errors.New("the management key is not hex")
		}
	}
	defer clear(mgmt)
	if err = y.VerifyPIN(pin); err != nil { // before the slots change
		return seal.YubiKeyPQ{}, pin, nil, err
	}
	devices, err := seal.FIDO2Devices()
	if err != nil {
		return seal.YubiKeyPQ{}, pin, nil, err
	}
	if len(devices) != 1 {
		return seal.YubiKeyPQ{}, pin, nil, fmt.Errorf("one FIDO2 device must be plugged in, not %d", len(devices))
	}
	k, err := y.CreatePQ(mgmt, pin, func() ([]byte, []byte, error) {
		nimble.Step("the FIDO2 part (ML-KEM-1024 from its hmac-secret): enter the FIDO2 PIN, then touch the YubiKey, twice")
		cred, hmac, err := seal.NewSSHFIDO2(devices[0])
		secret = bytes.Clone(hmac) // CreatePQ clears hmac
		return cred, hmac, err
	})
	return k, pin, secret, err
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
