package token

import (
	"bytes"
	"errors"
	"runtime"
	"strings"
	"sync"

	"github.com/nimblescape/nimble/cli"
	"github.com/nimblescape/nimble/pkg/keys"
	"github.com/nimblescape/nimble/pkg/nimble"
	"github.com/nimblescape/nimble/seal"
	"github.com/nimblescape/nimble/seal/sshkey"
)

// On Linux, nimble agent in a terminal also signs with the post-quantum keys of the YubiKey
// backups: ssh-mldsa87-p384 (keys/yubikey-pq/) and ssh-mldsa44-ed25519
// (keys/yubikey-mldsa44-ed25519/). It lists them after this machine's keys. A sign request for
// one opens the YubiKey through pcscd, asks for its PIV PIN on this terminal, gets the
// hmac-secret of its FIDO2 credential (FIDO2 PIN, touch) and opens the sealed key. Go signs
// with it: with ML-DSA-87, and P-384 in PIV slot 9a signs too (a second touch); or with both
// halves of ML-DSA-44 + Ed25519. Without a terminal there is no one to ask for the PINs, so
// the agent lists none of them.

// yubikeySSHKey is a post-quantum key of a YubiKey that the agent signs with.
type yubikeySSHKey struct {
	name    string // the YubiKey's name in the inventory
	typ     string // the key type
	serial  uint32 // the YubiKey's serial number
	blob    []byte
	pub     string // the public key file in the inventory
	touches string // what the YubiKey asks for after the PIV PIN
	sign    func(y *seal.YubiKeyPIV, pin, data []byte) ([]byte, error)
}

// yubikeySSHKeys lists the YubiKeys' post-quantum keys that the agent signs with: on Linux, with
// a terminal; ssh-mldsa87-p384 first.
var yubikeySSHKeys = func() []yubikeySSHKey {
	if runtime.GOOS != "linux" || !cli.Interactive() {
		return nil
	}
	return yubikeySSHKeysOf(keys.YubiKeyPQs(), keys.YubiKeyMLDSA44s())
}

func yubikeySSHKeysOf(pq []keys.YubiKeyPQ, pq44 []keys.YubiKeyMLDSA44) []yubikeySSHKey {
	var out []yubikeySSHKey
	for _, k := range pq {
		out = append(out, yubikeySSHKey{name: k.Name, typ: sshkey.CompositeType, serial: k.Key.Serial, blob: k.Blob(),
			pub: keys.YubiKeyPQPath(k.Name) + ".pub", touches: "then its FIDO2 PIN, and touch the YubiKey twice when it blinks",
			sign: func(y *seal.YubiKeyPIV, pin, data []byte) ([]byte, error) {
				return y.SignPQ(k.Key, pin, seal.SSHHMACSecret, data)
			}})
	}
	for _, k := range pq44 {
		out = append(out, yubikeySSHKey{name: k.Name, typ: sshkey.MLDSA44Ed25519Type, serial: k.Key.Serial, blob: k.Blob(),
			pub: keys.YubiKeyMLDSA44Path(k.Name) + ".pub", touches: "then its FIDO2 PIN, and touch the YubiKey when it blinks",
			sign: func(y *seal.YubiKeyPIV, pin, data []byte) ([]byte, error) {
				return y.SignMLDSA44Ed25519(k.Key, pin, seal.SSHHMACSecret, data)
			}})
	}
	return out
}

// yubikeyMu lets one YubiKey signature ask on the terminal at a time.
var yubikeyMu sync.Mutex

// yubikeySSHKeyOf is the YubiKey post-quantum key with this blob.
func yubikeySSHKeyOf(blob []byte) (yubikeySSHKey, bool) {
	for _, k := range yubikeySSHKeys() {
		if bytes.Equal(k.blob, blob) {
			return k, true
		}
	}
	return yubikeySSHKey{}, false
}

// yubikeySigner signs with the YubiKeys' post-quantum keys.
var yubikeySigner = signer{
	has: func(blob []byte) bool { _, ok := yubikeySSHKeyOf(blob); return ok },
	sign: func(blob, data []byte, reason string) ([]byte, error) {
		k, ok := yubikeySSHKeyOf(blob)
		if !ok {
			return nil, errors.New("no such YubiKey key")
		}
		yubikeyMu.Lock()
		defer yubikeyMu.Unlock()
		y, err := seal.OpenYubiKeyPIV(k.serial) // before any question: no YubiKey, no PIN
		if err != nil {
			return nil, err
		}
		defer y.Close()
		cli.Step("the YubiKey " + k.name + " signs (" + k.typ + "): " + strings.ReplaceAll(reason, "\n", " "))
		pin, err := cli.Secret("PIV PIN of the YubiKey " + k.name + "?")
		if err != nil {
			return nil, err
		}
		pinb := []byte(pin)
		defer clear(pinb)
		cli.Step(k.touches)
		return k.sign(y, pinb, data)
	},
}

// agentSigner signs with this Mac's keys (enclave helper) and with the YubiKeys'
// post-quantum keys.
var agentSigner = signer{
	has: func(blob []byte) bool { return enclaveSigner.has(blob) || yubikeySigner.has(blob) },
	sign: func(blob, data []byte, reason string) ([]byte, error) {
		if yubikeySigner.has(blob) {
			return yubikeySigner.sign(blob, data, reason)
		}
		return enclaveSigner.sign(blob, data, reason)
	},
}

// yubikeyIdentities are the YubiKeys' post-quantum keys for the agent's list of keys.
func yubikeyIdentities() []seal.AgentIdentity {
	var out []seal.AgentIdentity
	for _, k := range yubikeySSHKeys() {
		comment := keys.Parse(nimble.ReadTrim(k.pub)).Comment
		if comment == "" {
			comment = "yubikey-" + k.name
		}
		out = append(out, seal.AgentIdentity{Blob: k.blob, Comment: comment})
	}
	return out
}
