package seal

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// The test binary plays the enclave helper when fakeHelperEnv is set: the same requests and
// answers as helper/main.swift, with software keys and no seal. The real helper runs only on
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
		MLDSAPublic, P384Public []byte
		Message, Context        []byte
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
		answer(map[string][]byte{"mldsaKey": pq.Bytes(), "mldsaPublic": pq.PublicKey().Bytes(),
			"sealerKey": []byte("fake"), "sealedP384": d, "p384Public": q}, 0)
	case "sign":
		if req.Reason == "" {
			fail("malformed sign request")
		}
		pq, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), req.MLDSAKey)
		if err != nil {
			fail(err.Error())
		}
		ec, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), req.SealedP384)
		if err != nil {
			fail(err.Error())
		}
		ctx := string(req.Context)
		if mode == "wrong-context" {
			ctx = "other"
		}
		pqSig, _ := pq.Sign(nil, req.Message, &mldsa.Options{Context: ctx})
		h := sha512.Sum384(req.Message)
		r, s, _ := ecdsa.Sign(rand.Reader, ec, h[:])
		rs := make([]byte, 96)
		r.FillBytes(rs[:48])
		s.FillBytes(rs[48:])
		answer(map[string][]byte{"mldsaSignature": pqSig, "p384Signature": rs}, 0)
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

func TestHelperDir(t *testing.T) {
	a := HelperDir("/cache")
	if !strings.HasPrefix(a, "/cache/") || len(a) != len("/cache/")+12 {
		t.Fatalf("HelperDir = %q", a)
	}
	if !bytes.Contains(helperSource, []byte("SecureEnclave.MLDSA87.PrivateKey")) {
		t.Fatal("helper/main.swift is not embedded")
	}
}
