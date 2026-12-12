package token

import (
	"bytes"
	"errors"
	"runtime"
	"strings"
	"sync"

	"github.com/nimblescape/nimble/pkg/keys"
	"github.com/nimblescape/nimble/pkg/nimble"
	"github.com/nimblescape/nimble/seal"
)

// On Linux, nimble agent in a terminal also signs with the post-quantum keys of the YubiKey
// backups (keys/yubikey-pq/, ssh-mldsa87-p384): it lists them after this machine's keys, and
// a sign request for one opens the YubiKey through pcscd, asks for its PIV PIN on this
// terminal, gets the hmac-secret of its FIDO2 credential (FIDO2 PIN, touch), opens the sealed
// ML-DSA-87 key and signs with it and with P-384 in PIV slot 9a (touch). Without a terminal
// there is no one to ask for the PINs, so the agent lists none of them.

// yubikeyPQs lists the YubiKeys' post-quantum keys that the agent signs with: on Linux, with
// a terminal.
var yubikeyPQs = func() []keys.YubiKeyPQ {
	if runtime.GOOS != "linux" || !nimble.Interactive() {
		return nil
	}
	return keys.YubiKeyPQs()
}

// yubikeyMu lets one YubiKey signature ask on the terminal at a time.
var yubikeyMu sync.Mutex

// yubikeyPQ is the YubiKey post-quantum key with this blob.
func yubikeyPQ(blob []byte) (keys.YubiKeyPQ, bool) {
	for _, k := range yubikeyPQs() {
		if bytes.Equal(k.Blob(), blob) {
			return k, true
		}
	}
	return keys.YubiKeyPQ{}, false
}

// yubikeySigner signs with the YubiKeys' post-quantum keys.
var yubikeySigner = signer{
	has: func(blob []byte) bool { _, ok := yubikeyPQ(blob); return ok },
	sign: func(blob, data []byte, reason string) ([]byte, error) {
		k, ok := yubikeyPQ(blob)
		if !ok {
			return nil, errors.New("no such YubiKey key")
		}
		yubikeyMu.Lock()
		defer yubikeyMu.Unlock()
		y, err := seal.OpenYubiKeyPIV(k.Key.Serial) // before any question: no YubiKey, no PIN
		if err != nil {
			return nil, err
		}
		defer y.Close()
		nimble.Step("the YubiKey " + k.Name + " signs (" + seal.CompositeType + "): " + strings.ReplaceAll(reason, "\n", " "))
		pin, err := nimble.Secret("PIV PIN of the YubiKey " + k.Name + "?")
		if err != nil {
			return nil, err
		}
		pinb := []byte(pin)
		defer clear(pinb)
		nimble.Step("then its FIDO2 PIN, and touch the YubiKey twice when it blinks")
		return y.SignPQ(k.Key, pinb, seal.SSHHMACSecret, data)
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
	for _, k := range yubikeyPQs() {
		comment := keys.Parse(nimble.ReadTrim(keys.YubiKeyPQPath(k.Name) + ".pub")).Comment
		if comment == "" {
			comment = "yubikey-" + k.Name
		}
		out = append(out, seal.AgentIdentity{Blob: k.Blob(), Comment: comment})
	}
	return out
}
