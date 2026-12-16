package seal

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"strings"

	"github.com/nimblescape/nimble/seal/internal/pcsc"
	"github.com/nimblescape/nimble/seal/internal/piv"
	"github.com/nimblescape/nimble/seal/sshkey"
)

// YubiKeyPQ is the post-quantum ssh key of a YubiKey (yubikeyssh.go): what nimble keeps of
// it. Every private part stays with the YubiKey or is sealed for it, so the record may be
// shared: a workstation with the YubiKey plugged in signs with it.
type YubiKeyPQ struct {
	Serial       uint32 `json:"serial"`          // the YubiKey's serial number
	Credential   []byte `json:"fido2Credential"` // the FIDO2 credential of the hmac-secret
	KEMPublic    []byte `json:"kemPublic"`       // ML-KEM-1024 encapsulation key, from the hmac-secret
	SealerPublic []byte `json:"sealerPublic"`    // P-384 point of PIV slot 9d
	P384Public   []byte `json:"p384Public"`      // P-384 point of PIV slot 9a
	MLDSAPublic  []byte `json:"mldsaPublic"`     // ML-DSA-87 public key
	SealedMLDSA  []byte `json:"sealedMldsa"`     // the sealed ML-DSA-87 seed
}

// Public is the key's ssh-mldsa87-p384 public key.
func (k YubiKeyPQ) Public() sshkey.CompositeKey {
	return sshkey.CompositeKey{MLDSA: k.MLDSAPublic, P384: k.P384Public}
}

// Check reports a record that nimble can't use.
func (k YubiKeyPQ) Check() error {
	if _, _, err := k.Public().Keys(); err != nil {
		return err
	}
	if len(k.KEMPublic) != 1568 || len(k.SealerPublic) != sshkey.P384PointSize || len(k.SealedMLDSA) != SealedMLDSASize || len(k.Credential) == 0 {
		return errors.New("an incomplete YubiKey post-quantum key")
	}
	if _, err := ecdh.P384().NewPublicKey(k.SealerPublic); err != nil {
		return fmt.Errorf("the P-384 key of PIV slot 9d: %w", err)
	}
	return nil
}

// FIDO2SSHRelyingParty is the relying party ID of the FIDO2 credentials of the ssh keys.
const FIDO2SSHRelyingParty = "nimble:ssh"

// yubikeySSHSalt is the salt of the hmac-secret of an ssh key's FIDO2 credential.
var yubikeySSHSalt = sha256.Sum256([]byte(yubikeySealInfo + " fido2 hmac-secret salt"))

// PIV policies of the two slots: the PIN once per session for both; a touch for every
// signature of slot 9a, as Touch ID on a Mac; none for slot 9d, whose key agreement comes
// with the FIDO2 assertion, which asks for a touch already.
const (
	slot9aPIN   = piv.PINOnce
	slot9aTouch = piv.TouchAlways
	slot9dPIN   = piv.PINOnce
	slot9dTouch = piv.TouchNever
)

// usedSlots lists the slots of the YubiKey's PIV application that nimble's key needs (9a
// and 9d) and that hold a key already, with the key's public point.
func usedSlots(c *piv.Card) (map[piv.Slot][]byte, error) {
	used := map[piv.Slot][]byte{}
	for _, s := range []piv.Slot{piv.Authentication, piv.KeyManagement} {
		m, err := c.Metadata(s)
		var se *piv.StatusError
		switch {
		case errors.As(err, &se) && se.SW == 0x6a82:
			continue // empty
		case err != nil:
			return nil, err
		}
		used[s] = m.Public
	}
	return used, nil
}

// createYubiKeyPQ makes a post-quantum ssh key on the YubiKey c, whose management key is
// mgmt and PIN pin: new P-384 keys in PIV slots 9a and 9d, a new ML-DSA-87 key in Go, its
// seed sealed with ML-KEM-1024 (from hmac, the hmac-secret of the FIDO2 credential cred)
// + P-384 (slot 9d). The slots must be empty, or the caller has agreed to replace them.
func createYubiKeyPQ(c *piv.Card, serial uint32, mgmt, pin, cred, hmac []byte) (YubiKeyPQ, error) {
	dk, err := yubikeyKEM(hmac)
	if err != nil {
		return YubiKeyPQ{}, err
	}
	if err := c.AuthenticateManagementKey(mgmt); err != nil {
		return YubiKeyPQ{}, fmt.Errorf("the PIV management key: %w", err)
	}
	p384, err := c.GenerateP384(piv.Authentication, slot9aPIN, slot9aTouch)
	if err != nil {
		return YubiKeyPQ{}, fmt.Errorf("the P-384 key of PIV slot 9a: %w", err)
	}
	sealer, err := c.GenerateP384(piv.KeyManagement, slot9dPIN, slot9dTouch)
	if err != nil {
		return YubiKeyPQ{}, fmt.Errorf("the P-384 key of PIV slot 9d: %w", err)
	}
	pq, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return YubiKeyPQ{}, err
	}
	seed := pq.Bytes()
	defer clear(seed)
	k := YubiKeyPQ{Serial: serial, Credential: cred, KEMPublic: dk.EncapsulationKey().Bytes(),
		SealerPublic: sealer, P384Public: p384, MLDSAPublic: pq.PublicKey().Bytes()}
	if k.SealedMLDSA, err = sealMLDSASeed(k.KEMPublic, k.SealerPublic, k.Public().Blob(), seed); err != nil {
		return YubiKeyPQ{}, err
	}
	// the seal must open on this YubiKey before anyone relies on it
	if err := c.VerifyPIN(pin); err != nil {
		return YubiKeyPQ{}, err
	}
	opened, err := openMLDSASeed(dk, k.slot9d(c), k.Public().Blob(), k.SealedMLDSA)
	if err != nil {
		return YubiKeyPQ{}, err
	}
	defer clear(opened)
	if !bytes.Equal(opened, seed) {
		return YubiKeyPQ{}, errors.New("the sealed ML-DSA-87 key does not open on the YubiKey")
	}
	return k, k.Check()
}

func (k YubiKeyPQ) slot9d(c *piv.Card) slotExchanger { return slot9d(c, k.SealerPublic) }

// slot9d is the key of PIV slot 9d of the YubiKey c, whose public point the caller checked.
func slot9d(c *piv.Card, public []byte) slotExchanger {
	pub, _ := ecdh.P384().NewPublicKey(public)
	return slotExchanger{public: pub, agree: func(peer *ecdh.PublicKey) ([]byte, error) {
		return c.ECDHP384(piv.KeyManagement, peer)
	}}
}

// signYubiKeyPQ signs data with the key k on the YubiKey c: the PIN (once per session),
// the ML-DSA-87 key opened with the hmac-secret hmac and slot 9d, ML-DSA-87 in Go, P-384 on
// the YubiKey (a touch). It returns the ssh-mldsa87-p384 signature, checked.
func signYubiKeyPQ(c *piv.Card, k YubiKeyPQ, pin, hmac, data []byte) ([]byte, error) {
	if err := k.Check(); err != nil {
		return nil, err
	}
	if err := checkSlot(c, piv.Authentication, k.P384Public); err != nil {
		return nil, err
	}
	dk, err := openSealingKey(c, k.SealerPublic, k.KEMPublic, pin, hmac)
	if err != nil {
		return nil, err
	}
	blob := k.Public().Blob()
	seed, err := openMLDSASeed(dk, k.slot9d(c), blob, k.SealedMLDSA)
	if err != nil {
		return nil, err
	}
	pq, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	clear(seed)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(pq.PublicKey().Bytes(), k.MLDSAPublic) {
		return nil, errors.New("the opened ML-DSA-87 key is not the key's")
	}
	m := sshkey.CompositeMessage(data)
	mldsaSig, err := pq.Sign(nil, m, &mldsa.Options{Context: sshkey.CompositeLabel})
	if err != nil {
		return nil, err
	}
	h := sha512.Sum384(m)
	rs, err := c.SignP384(piv.Authentication, h[:])
	if err != nil {
		return nil, fmt.Errorf("the P-384 signature of PIV slot 9a: %w", err)
	}
	sig, err := sshkey.CompositeSignature(mldsaSig, rs)
	if err != nil {
		return nil, err
	}
	if err := k.Public().Verify(data, sig); err != nil {
		return nil, fmt.Errorf("the YubiKey's signature does not verify: %w", err)
	}
	return sig, nil
}

// YubiKeyPIV is a session with the PIV application of a YubiKey through pcscd (Linux): a
// transaction holds the YubiKey until Close, which resets it, so that its PIN is no longer
// verified for other programs.
type YubiKeyPIV struct {
	Serial  uint32
	Version piv.Version
	app     *piv.Card // the PIV application
	ctx     *pcsc.Context
	card    *pcsc.Card
}

// OpenYubiKeyPIV opens the PIV application of the YubiKey with serial, or of the only
// YubiKey that is plugged in when serial is 0. It needs firmware 5.3 or later.
func OpenYubiKeyPIV(serial uint32) (*YubiKeyPIV, error) {
	ctx, err := pcsc.Open(pcsc.Socket())
	if err != nil {
		return nil, err
	}
	readers, err := ctx.Readers()
	if err != nil {
		ctx.Close()
		return nil, err
	}
	var found []*YubiKeyPIV
	var errs []error
	for _, r := range readers {
		if !r.Present || !yubikeyReader(r.Name) {
			continue
		}
		y, err := openReader(ctx, r.Name)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", r.Name, err))
			continue
		}
		if serial != 0 && y.Serial != serial {
			y.release()
			continue
		}
		found = append(found, y)
	}
	switch {
	case len(found) == 1:
		return found[0], nil
	case len(found) > 1:
		for _, y := range found {
			y.release()
		}
		ctx.Close()
		return nil, errors.New("more than one YubiKey is plugged in: leave one")
	}
	ctx.Close()
	if serial != 0 {
		errs = append([]error{fmt.Errorf("the YubiKey %d is not plugged in", serial)}, errs...)
	} else {
		errs = append([]error{errors.New("no YubiKey is plugged in")}, errs...)
	}
	return nil, errors.Join(errs...)
}

// yubikeyReader reports whether a reader is a YubiKey: Yubico names its readers "Yubico YubiKey …".
var yubikeyReader = func(name string) bool { return strings.Contains(strings.ToLower(name), "yubikey") }

// DefaultPIVManagementKey is the PIV management key of a new YubiKey.
func DefaultPIVManagementKey() []byte { return append([]byte(nil), piv.DefaultManagementKey...) }

func openReader(ctx *pcsc.Context, name string) (*YubiKeyPIV, error) {
	card, err := ctx.Connect(name)
	if err != nil {
		return nil, err
	}
	y := &YubiKeyPIV{ctx: ctx, card: card}
	if err := card.Begin(); err != nil {
		card.Close()
		return nil, err
	}
	if y.app, err = piv.Select(card); err == nil {
		if y.Version, err = y.app.Version(); err == nil && !y.Version.AtLeast(5, 3) {
			err = fmt.Errorf("the YubiKey has firmware %s: nimble needs 5.3 or later", y.Version)
		}
	}
	if err == nil {
		y.Serial, err = y.app.Serial()
	}
	if err != nil {
		y.release()
		return nil, err
	}
	return y, nil
}

// release ends the transaction and resets the YubiKey, but keeps the pcscd context.
func (y *YubiKeyPIV) release() {
	_ = y.card.End()
	_ = y.card.Close()
}

// Close releases the YubiKey (reset) and the connection to pcscd.
func (y *YubiKeyPIV) Close() error {
	y.release()
	return y.ctx.Close()
}

// UsedSlots names the PIV slots that the post-quantum ssh key needs ("9a", "9d") and that
// hold a key already: a new key replaces it.
func (y *YubiKeyPIV) UsedSlots() ([]string, error) {
	used, err := usedSlots(y.app)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, s := range []piv.Slot{piv.Authentication, piv.KeyManagement} {
		if _, ok := used[s]; ok {
			names = append(names, fmt.Sprintf("%02x", byte(s)))
		}
	}
	return names, nil
}

// Factory reports which secrets of the PIV application still have their factory values:
// the PIN (123456), the PUK (12345678) and the management key.
func (y *YubiKeyPIV) Factory() (pin, puk, mgmt bool, err error) {
	var m [3]piv.Metadata
	for i, ref := range []piv.Slot{piv.PIN, piv.PUK, piv.ManagementKey} {
		if m[i], err = y.app.Metadata(ref); err != nil {
			return false, false, false, err
		}
	}
	return m[0].Default, m[1].Default, m[2].Default, nil
}

// SetPIN replaces the factory PIN with pin (6 to 8 characters).
func (y *YubiKeyPIV) SetPIN(pin []byte) error {
	return y.app.ChangePIN([]byte(piv.DefaultPIN), pin)
}

// SetPUK replaces the factory PUK with puk (6 to 8 characters).
func (y *YubiKeyPIV) SetPUK(puk []byte) error {
	return y.app.ChangePUK([]byte(piv.DefaultPUK), puk)
}

// VerifyPIN verifies the PIV PIN for this session.
func (y *YubiKeyPIV) VerifyPIN(pin []byte) error { return y.app.VerifyPIN(pin) }

// CreatePQ makes the post-quantum ssh key on the YubiKey (see createYubiKeyPQ); fido2 makes
// the FIDO2 credential and returns it with its hmac-secret.
func (y *YubiKeyPIV) CreatePQ(mgmt, pin []byte, fido2 func() (cred, hmac []byte, err error)) (YubiKeyPQ, error) {
	cred, hmac, err := fido2()
	if err != nil {
		return YubiKeyPQ{}, err
	}
	defer clear(hmac)
	return createYubiKeyPQ(y.app, y.Serial, mgmt, pin, cred, hmac)
}

// SignPQ signs data with the post-quantum ssh key k of this YubiKey (see signYubiKeyPQ);
// hmac returns the hmac-secret of the key's FIDO2 credential.
func (y *YubiKeyPIV) SignPQ(k YubiKeyPQ, pin []byte, hmac func(cred []byte) ([]byte, error), data []byte) ([]byte, error) {
	if k.Serial != y.Serial {
		return nil, fmt.Errorf("the key is on the YubiKey %d, not on %d", k.Serial, y.Serial)
	}
	secret, err := hmac(k.Credential)
	if err != nil {
		return nil, err
	}
	defer clear(secret)
	return signYubiKeyPQ(y.app, k, pin, secret, data)
}

// NewSSHFIDO2 makes the FIDO2 credential of a new post-quantum ssh key on the FIDO2 device
// (relying party nimble:ssh; PIN, then touch) and gets its hmac-secret (touch again), for
// YubiKeyPIV.CreatePQ.
func NewSSHFIDO2(device string) (cred, hmac []byte, err error) {
	if cred, err = fido2Credential(device, FIDO2SSHRelyingParty, "nimble-ssh"); err != nil {
		return nil, nil, err
	}
	hmac, err = fido2HMACSecret(device, FIDO2SSHRelyingParty, cred, yubikeySSHSalt[:])
	return cred, hmac, err
}

// SSHHMACSecret gets the hmac-secret of a post-quantum ssh key's FIDO2 credential from the
// plugged-in FIDO2 devices (PIN, touch), for YubiKeyPIV.SignPQ.
func SSHHMACSecret(cred []byte) ([]byte, error) {
	if !FIDO2Tools() {
		return nil, errors.New("the YubiKey's FIDO2 part needs the tools of libfido2 (fido2-tools): nimble apply sets them up")
	}
	devices, err := FIDO2Devices()
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, dev := range devices {
		secret, err := fido2HMACSecret(dev, FIDO2SSHRelyingParty, cred, yubikeySSHSalt[:])
		if err == nil {
			return secret, nil
		}
		errs = append(errs, err)
	}
	if len(errs) == 0 {
		return nil, errors.New("no FIDO2 device is plugged in")
	}
	return nil, errors.Join(errs...)
}

// checkSlot reports an error when PIV slot s of the YubiKey c doesn't hold the key with the
// public point want.
func checkSlot(c *piv.Card, s piv.Slot, want []byte) error {
	m, err := c.Metadata(s)
	if err != nil {
		return fmt.Errorf("PIV slot %02x: %w", byte(s), err)
	}
	if !bytes.Equal(m.Public, want) {
		return fmt.Errorf("PIV slot %02x of this YubiKey holds another key than the key's record names", byte(s))
	}
	return nil
}

// openSealingKey readies the sealing key of the YubiKey c for one open: it checks slot 9d
// against sealerPublic, verifies the PIV PIN pin (once per session), and derives the
// ML-KEM-1024 key from hmac, the hmac-secret of the FIDO2 credential, which must be
// kemPublic's.
func openSealingKey(c *piv.Card, sealerPublic, kemPublic, pin, hmac []byte) (*mlkem.DecapsulationKey1024, error) {
	if err := checkSlot(c, piv.KeyManagement, sealerPublic); err != nil {
		return nil, err
	}
	if ok, _, err := c.PINVerified(); err != nil {
		return nil, err
	} else if !ok {
		if err := c.VerifyPIN(pin); err != nil {
			return nil, err
		}
	}
	dk, err := yubikeyKEM(hmac)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(dk.EncapsulationKey().Bytes(), kemPublic) {
		return nil, errors.New("the FIDO2 credential gave another hmac-secret: another YubiKey, or another credential")
	}
	return dk, nil
}
