package seal

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/nimblescape/nimble/seal/sshkey"
)

// The test binary plays the enclave helper when fakeHelperEnv is set: the same requests and
// answers as helper/main.swift, with software keys and no seal: sealedP384 holds the P-384
// scalar in clear, padded to the size of a real seal. The real helper runs only on
// a Mac with a Secure Enclave (nimble key pq-check).
const fakeHelperEnv = "NIMBLE_FAKE_ENCLAVE_HELPER"

func TestMain(m *testing.M) {
	if mode := os.Getenv(fakeHelperEnv); mode != "" {
		fakeHelper(mode)
		return
	}
	os.Exit(m.Run())
}

func fakeHelper(mode string) {
	answer := func(v any, code int) {
		json.NewEncoder(os.Stdout).Encode(v)
		os.Exit(code)
	}
	fail := func(msg string) { answer(map[string]string{"error": msg}, 1) }
	var req struct {
		Op                      string
		Reason                  string
		MLDSAKey, SealedP384    []byte
		SealerKemKey            []byte
		MLDSAPublic, P384Public []byte
		Message, Context        *[]byte // nil when missing or null, as the helper reads them
		SealedEd25519           []byte
		Ed25519Public           []byte
		MLDSA44Ed25519Key       []byte
		MLDSA44Ed25519Public    []byte
		SealedMLDSA44Ed25519    []byte
	}
	if err := json.NewDecoder(os.Stdin).Decode(&req); err != nil {
		fail("malformed request")
	}
	switch req.Op {
	case "create":
		pq, _ := mldsa.GenerateKey(mldsa.MLDSA87())
		ec, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		d, _ := ec.Bytes()
		q, _ := ec.PublicKey.Bytes()
		sealed := append(d, make([]byte, SealedP384Size-len(d))...)
		answer(map[string][]byte{"mldsaKey": pq.Bytes(), "mldsaPublic": pq.PublicKey().Bytes(),
			"sealerKey": []byte("fake"), "sealerKemKey": []byte("fake"), "sealedP384": sealed, "p384Public": q}, 0)
	case "create-seal":
		kem, _ := mlkem.GenerateKey1024()
		ec, _ := ecdh.P384().GenerateKey(rand.Reader)
		sealed := append(ec.Bytes(), make([]byte, SealedP384Size-len(ec.Bytes()))...)
		answer(map[string][]byte{"id": []byte("fake"), "kemKey": kem.Bytes(), "kemPublic": kem.EncapsulationKey().Bytes(),
			"sealerKey": []byte("fake"), "sealerKemKey": []byte("fake"), "sealedP384": sealed, "p384Public": ec.PublicKey().Bytes()}, 0)
	case "sign", "sign-unseal":
		if req.Reason == "" || req.Message == nil || req.Context == nil || len(req.SealerKemKey) == 0 {
			fail("malformed " + req.Op + " request")
		}
		pq, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), req.MLDSAKey)
		if err != nil {
			fail(err.Error())
		}
		scalar := req.SealedP384[:48]
		if mode == "wrong-p384" {
			other, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
			scalar, _ = other.Bytes()
		}
		ec, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), scalar)
		if err != nil {
			fail(err.Error())
		}
		message, ctx := *req.Message, string(*req.Context)
		if mode == "wrong-context" {
			ctx = "other"
		}
		pqSig, _ := pq.Sign(nil, message, &mldsa.Options{Context: ctx})
		if req.Op == "sign-unseal" {
			answer(map[string][]byte{"mldsaSignature": pqSig, "p384Key": scalar}, 0)
		}
		h := sha512.Sum384(message)
		r, s, _ := ecdsa.Sign(rand.Reader, ec, h[:])
		rs := make([]byte, 96)
		r.FillBytes(rs[:48])
		s.FillBytes(rs[48:])
		answer(map[string][]byte{"mldsaSignature": pqSig, "p384Signature": rs}, 0)
	case "create-ed25519":
		public, key, _ := ed25519.GenerateKey(rand.Reader)
		sealed := append(key.Seed(), make([]byte, SealedEd25519Size-ed25519.SeedSize)...)
		answer(map[string][]byte{"sealerKey": []byte("fake"), "sealerKemKey": []byte("fake"),
			"sealedEd25519": sealed, "ed25519Public": public}, 0)
	case "unseal-ed25519":
		if req.Reason == "" || len(req.SealerKemKey) == 0 {
			fail("malformed unseal-ed25519 request")
		}
		seed := req.SealedEd25519[:ed25519.SeedSize]
		if mode == "wrong-ed25519" {
			_, other, _ := ed25519.GenerateKey(rand.Reader)
			seed = other.Seed()
		}
		answer(map[string][]byte{"ed25519Key": seed}, 0)
	case "seal-mldsa44-ed25519":
		if len(req.MLDSA44Ed25519Key) != MLDSA44Ed25519KeySize || len(req.MLDSA44Ed25519Public) != 1344 {
			fail("the ssh-mldsa44-ed25519 key has the wrong size")
		}
		sealed := append(req.MLDSA44Ed25519Key, make([]byte, SealedMLDSA44Ed25519Size-MLDSA44Ed25519KeySize)...)
		answer(map[string][]byte{"sealerKey": []byte("fake"), "sealerKemKey": []byte("fake"), "sealedMldsa44Ed25519": sealed}, 0)
	case "unseal-mldsa44-ed25519":
		if req.Reason == "" || len(req.SealerKemKey) == 0 || len(req.MLDSA44Ed25519Public) != 1344 {
			fail("malformed unseal-mldsa44-ed25519 request")
		}
		key := req.SealedMLDSA44Ed25519[:MLDSA44Ed25519KeySize]
		if mode == "wrong-mldsa44" {
			key, _ = NewMLDSA44Ed25519()
		}
		answer(map[string][]byte{"mldsa44Ed25519Key": key}, 0)
	default:
		fail("unknown request " + req.Op)
	}
}

func fakeHelperFor(t *testing.T, mode string) Helper {
	t.Setenv(fakeHelperEnv, mode)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return Helper{Path: exe}
}

func TestHelperCreateSign(t *testing.T) {
	h := fakeHelperFor(t, "ok")
	k, err := h.Create()
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("userauth request")
	sig, err := h.Sign(k, data, "log in to swan as debian")
	if err != nil {
		t.Fatal(err)
	}
	if err := k.Public().Verify(data, sig); err != nil {
		t.Fatal(err)
	}
	if err := k.Public().Verify([]byte("other"), sig); err == nil {
		t.Fatal("the signature verifies for other data")
	}
}

// A helper whose ML-DSA part signs with another context makes no ssh signature: nimble
// checks every signature before it hands it out.
func TestHelperSignatureChecked(t *testing.T) {
	k, err := fakeHelperFor(t, "ok").Create()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fakeHelperFor(t, "wrong-context").Sign(k, []byte("data"), "reason"); err == nil || !strings.Contains(err.Error(), "ML-DSA-87") {
		t.Fatalf("a wrong signature: %v", err)
	}
}

// SignUnseal gives the ML-DSA-87 signature and the P-384 key, and the caller signs with
// the P-384 key itself: here as the terminal login of nimbleSEC does, with an empty context.
func TestHelperSignUnseal(t *testing.T) {
	h := fakeHelperFor(t, "ok")
	k, err := h.Create()
	if err != nil {
		t.Fatal(err)
	}
	message := append([]byte("nimbleSEC login 1\x00"), bytes.Repeat([]byte{7}, 64)...)
	sig, key, err := h.SignUnseal(k, message, nil, "log in to grizzly")
	if err != nil {
		t.Fatal(err)
	}
	pq, ec, err := k.Public().Keys()
	if err != nil {
		t.Fatal(err)
	}
	if err := mldsa.Verify(pq, message, sig, &mldsa.Options{}); err != nil {
		t.Fatalf("the ML-DSA-87 signature: %v", err)
	}
	digest := sha512.Sum384(message)
	p384Sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if !ecdsa.VerifyASN1(ec, digest[:], p384Sig) {
		t.Fatal("a signature of the opened P-384 key does not verify with the public key")
	}
}

// nimble checks both parts before it hands them out: the ML-DSA-87 signature and the
// P-384 key.
func TestHelperSignUnsealChecked(t *testing.T) {
	k, err := fakeHelperFor(t, "ok").Create()
	if err != nil {
		t.Fatal(err)
	}
	for mode, want := range map[string]string{"wrong-context": "ML-DSA-87", "wrong-p384": "P-384"} {
		if _, key, err := fakeHelperFor(t, mode).SignUnseal(k, []byte("data"), []byte("ctx"), "reason"); err == nil || key != nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", mode, err)
		}
	}
	if _, _, err := fakeHelperFor(t, "ok").SignUnseal(k, []byte("data"), nil, ""); err == nil || !strings.Contains(err.Error(), "malformed sign-unseal request") {
		t.Fatalf("an empty reason: %v", err)
	}
}

func TestHelperError(t *testing.T) {
	h := fakeHelperFor(t, "ok")
	k, err := h.Create()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.Sign(k, []byte("data"), ""); err == nil || !strings.Contains(err.Error(), "the enclave helper: malformed sign request") {
		t.Fatalf("an empty reason: %v", err)
	}
}

// A key of an older nimble, whose P-384 key is sealed for P-256 alone, goes to no helper.
func TestHelperOldKey(t *testing.T) {
	h := fakeHelperFor(t, "ok")
	k, err := h.Create()
	if err != nil {
		t.Fatal(err)
	}
	if err := k.Check(); err != nil {
		t.Fatalf("a new key: %v", err)
	}
	old := k
	old.SealerKEMKey, old.SealedP384 = nil, make([]byte, 65+12+48+16)
	if _, err := h.Sign(old, []byte("data"), "reason"); !errors.Is(err, ErrOldHelperKey) {
		t.Fatalf("Sign with an old key: %v", err)
	}
	if _, _, err := h.SignUnseal(old, []byte("data"), nil, "reason"); !errors.Is(err, ErrOldHelperKey) {
		t.Fatalf("SignUnseal with an old key: %v", err)
	}
}

// The daily key: the helper opens the sealed Ed25519 key, Go signs, and the signature
// verifies with the public key in the ssh blob.
func TestHelperEd25519(t *testing.T) {
	h := fakeHelperFor(t, "ok")
	k, err := h.CreateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("userauth request")
	sig, err := h.SignEd25519(k, data, "log in to swan as debian")
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(k.Ed25519Public, data, sig) {
		t.Fatal("the signature does not verify")
	}
	if want := append([]byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"), k.Ed25519Public...); !bytes.Equal(k.Blob(), want) {
		t.Errorf("blob %x", k.Blob())
	}
	if _, err := fakeHelperFor(t, "wrong-ed25519").SignEd25519(k, data, "reason"); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Errorf("a wrong key: %v", err)
	}
	if _, err := h.SignEd25519(k, data, ""); err == nil || !strings.Contains(err.Error(), "malformed unseal-ed25519 request") {
		t.Errorf("an empty reason: %v", err)
	}
	k.SealedEd25519 = k.SealedEd25519[:100]
	if _, err := h.SignEd25519(k, data, "reason"); err == nil {
		t.Error("a key of the wrong form went to the helper")
	}
}

func TestHelperDir(t *testing.T) {
	a := HelperDir("/cache")
	if !strings.HasPrefix(a, "/cache/") || len(a) != len("/cache/")+12 {
		t.Fatalf("HelperDir = %q", a)
	}
	if !bytes.Contains(helperSource, []byte("SecureEnclave.MLDSA87.PrivateKey")) {
		t.Fatal("helper/main.swift is not embedded")
	}
}

// The ssh-mldsa44-ed25519 key: Go makes it, the helper seals and opens it, Go signs, and the
// signature verifies with the public key in the ssh blob.
func TestHelperMLDSA44Ed25519(t *testing.T) {
	h := fakeHelperFor(t, "ok")
	k, err := h.CreateMLDSA44Ed25519()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := sshkey.ParseMLDSA44Ed25519Key(k.Blob())
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("userauth request")
	sig, err := h.SignMLDSA44Ed25519(k, data, "log in to swan as debian")
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.Verify(data, sig); err != nil {
		t.Fatal(err)
	}
	if _, err := fakeHelperFor(t, "wrong-mldsa44").SignMLDSA44Ed25519(k, data, "reason"); err == nil || !strings.Contains(err.Error(), "not the key's") {
		t.Errorf("a wrong key: %v", err)
	}
	if _, err := h.SignMLDSA44Ed25519(k, data, ""); err == nil || !strings.Contains(err.Error(), "malformed unseal-mldsa44-ed25519 request") {
		t.Errorf("an empty reason: %v", err)
	}
	bad := k
	bad.Sealed = bad.Sealed[:100]
	if _, err := h.SignMLDSA44Ed25519(bad, data, "reason"); err == nil {
		t.Error("a key of the wrong form went to the helper")
	}
	bad = k
	bad.PublicKey = bad.PublicKey[:1343]
	if err := bad.Check(); err == nil {
		t.Error("a short public key passed the check")
	}
}

// The helper of this nimble makes every key for the fingers enrolled now and asks for Touch ID
// at each use: nimble marks each key it makes so, and a key file without the mark is one of an
// older nimble, made for any enrolled finger.
func TestKeyAccess(t *testing.T) {
	for _, want := range []string{".biometryCurrentSet]", "touchIDAuthenticationAllowableReuseDuration = 0"} {
		if !bytes.Contains(helperSource, []byte(want)) {
			t.Errorf("helper/main.swift has no %q", want)
		}
	}
	if bytes.Contains(helperSource, []byte(".biometryAny")) {
		t.Error("helper/main.swift still makes keys for any enrolled finger")
	}

	h := fakeHelperFor(t, "ok")
	pq, err := h.Create()
	if err != nil {
		t.Fatal(err)
	}
	sk, err := h.CreateSealKey()
	if err != nil {
		t.Fatal(err)
	}
	daily, err := h.CreateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	pq44, err := h.CreateMLDSA44Ed25519()
	if err != nil {
		t.Fatal(err)
	}
	for name, a := range map[string]KeyAccess{"create": pq.KeyAccess, "create-seal": sk.KeyAccess, "create-ed25519": daily.KeyAccess, "seal-mldsa44-ed25519": pq44.KeyAccess} {
		if a.Access != AccessCurrentSet || a.AnyFinger() {
			t.Errorf("%s: access %q", name, a.Access)
		}
	}

	// the mark is in the key file, and a file without it is a key for any finger
	b, err := json.Marshal(daily)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte(`"access":"biometryCurrentSet"`)) {
		t.Errorf("key file %s", b)
	}
	var old Ed25519HelperKey
	if err := json.Unmarshal(bytes.Replace(b, []byte(`,"access":"biometryCurrentSet"`), nil, 1), &old); err != nil {
		t.Fatal(err)
	}
	if !old.AnyFinger() || old.Check() != nil {
		t.Errorf("a key of an older nimble: any finger %v, check %v", old.AnyFinger(), old.Check())
	}
}
