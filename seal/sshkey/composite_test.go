package sshkey

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

// testComposite is a software ssh-mldsa87-p384 key for the tests: the signer side that the
// enclave helper is on a Mac.
type testComposite struct {
	pq *mldsa.PrivateKey
	ec *ecdsa.PrivateKey
}

func (k testComposite) public(t *testing.T) CompositeKey {
	t.Helper()
	q, err := k.ec.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return CompositeKey{MLDSA: k.pq.PublicKey().Bytes(), P384: q}
}

func (k testComposite) sign(t *testing.T, data []byte) []byte {
	t.Helper()
	m := CompositeMessage(data)
	pqSig, err := k.pq.Sign(nil, m, &mldsa.Options{Context: CompositeLabel})
	if err != nil {
		t.Fatal(err)
	}
	h := sha512.Sum384(m)
	r, s, err := ecdsa.Sign(rand.Reader, k.ec, h[:])
	if err != nil {
		t.Fatal(err)
	}
	rs := make([]byte, 2*P384ScalarSize)
	r.FillBytes(rs[:P384ScalarSize])
	s.FillBytes(rs[P384ScalarSize:])
	sig, err := CompositeSignature(pqSig, rs)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// The example key of draft-ietf-sshm-composite-sigs-01, appendix "ssh-mldsa87-p384": its
// public key blob is testdata/composite/draft-01.pub.hex, copied from the draft.
func draftKey(t *testing.T) testComposite {
	t.Helper()
	seed := sha3.SumSHAKE256([]byte("We have time to grow old. The air is full of our cries"), 80)
	want, _ := hex.DecodeString("6892e5d6802b31b0f8e2f1ff554184aa0f2c54688da7596c12c555617e7c8e54" +
		"95374a69aad621a53534d711fc4c394ba4303529982091bfd21ac46a4892a2e34da5e4378a0c3851da644e19be64e6d2")
	if !bytes.Equal(seed, want) {
		t.Fatalf("seed %x, the draft prints %x", seed, want)
	}
	pq, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed[:32])
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), seed[32:])
	if err != nil {
		t.Fatal(err)
	}
	return testComposite{pq: pq, ec: ec}
}

func TestCompositeDraftKey(t *testing.T) {
	text, err := os.ReadFile("testdata/composite/draft-01.pub.hex")
	if err != nil {
		t.Fatal(err)
	}
	want, err := hex.DecodeString(strings.TrimSpace(string(text)))
	if err != nil {
		t.Fatal(err)
	}
	k := draftKey(t).public(t)
	if got := k.Blob(); !bytes.Equal(got, want) {
		t.Fatalf("public key blob differs from the draft's example\n got %x\nwant %x", got[:64], want[:64])
	}
	parsed, err := ParseCompositeKey(want)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(parsed.MLDSA, k.MLDSA) || !bytes.Equal(parsed.P384, k.P384) {
		t.Fatal("ParseCompositeKey doesn't return the key's parts")
	}
}

func TestCompositeMessage(t *testing.T) {
	m := CompositeMessage([]byte("abc"))
	h := sha512.Sum512([]byte("abc"))
	want := append([]byte("CompositeAlgorithmSignatures2025COMPSIG-MLDSA87-ECDSA-P384-SHA512\x00"), h[:]...)
	if !bytes.Equal(m, want) {
		t.Fatalf("M' = %q", m)
	}
}

func TestCompositeSignVerify(t *testing.T) {
	k := draftKey(t)
	pub := k.public(t)
	data := []byte("session identifier and userauth request")
	sig := k.sign(t, data)
	if err := pub.Verify(data, sig); err != nil {
		t.Fatal(err)
	}
	if err := pub.Verify(append(data, '.'), sig); err == nil {
		t.Fatal("a signature of other data verifies")
	}
	// each part on its own must fail the whole signature
	head := 4 + len(CompositeType) + 4
	for name, at := range map[string]int{"ML-DSA-87": head + 100, "P-384": len(sig) - 5} {
		bad := bytes.Clone(sig)
		bad[at] ^= 0x01
		if err := pub.Verify(data, bad); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("a changed %s part: %v", name, err)
		}
	}
	other := testComposite{pq: k.pq, ec: mustP384(t)}
	if err := other.public(t).Verify(data, sig); err == nil {
		t.Fatal("a signature verifies with another P-384 key")
	}
}

func mustP384(t *testing.T) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestParseCompositeKeyRefuses(t *testing.T) {
	good := draftKey(t).public(t)
	for name, blob := range map[string][]byte{
		"empty":       nil,
		"other type":  CompositeKey{MLDSA: good.MLDSA, P384: good.P384}.blobAs("ssh-mldsa44-ed25519"),
		"short point": CompositeKey{MLDSA: good.MLDSA, P384: good.P384[:65]}.Blob(),
		"not a point": CompositeKey{MLDSA: good.MLDSA, P384: append([]byte{4}, make([]byte, 96)...)}.Blob(),
		"trailing":    append(good.Blob(), 0),
	} {
		if _, err := ParseCompositeKey(blob); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func (k CompositeKey) blobAs(typ string) []byte {
	b := k.Blob()
	return append(append([]byte{0, 0, 0, byte(len(typ))}, typ...), b[4+len(CompositeType):]...)
}

// testdata/composite/openssh.* come from OpenSSH portable at 417442682 (2026-12-11), the first
// source with ssh-mldsa87-p384: ssh-keygen -t mldsa87-p384, then ssh-keygen -Y sign -n file.
// The private key was not kept.
func TestCompositeOpenSSHSignature(t *testing.T) {
	line, err := os.ReadFile("testdata/composite/openssh.pub")
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(string(line))
	if len(f) < 2 || f[0] != CompositeType {
		t.Fatalf("openssh.pub: %.40q", line)
	}
	blob, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ParseCompositeKey(blob)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := os.ReadFile("testdata/composite/openssh.msg")
	if err != nil {
		t.Fatal(err)
	}
	armored, err := os.ReadFile("testdata/composite/openssh.msg.sig")
	if err != nil {
		t.Fatal(err)
	}
	signed, sig := sshsig(t, armored, msg, blob)
	if err := pub.Verify(signed, sig); err != nil {
		t.Fatal(err)
	}
	if err := pub.Verify(append(signed, 0), sig); err == nil {
		t.Fatal("OpenSSH's signature verifies for other data")
	}
}

// sshsig reads an SSH SIGNATURE (OpenSSH's PROTOCOL.sshsig) and returns the data its key
// signed and the signature blob.
func sshsig(t *testing.T, armored, msg, key []byte) (signed, sig []byte) {
	t.Helper()
	s := string(armored)
	s = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "-----BEGIN SSH SIGNATURE-----"))
	s = strings.TrimSuffix(s, "-----END SSH SIGNATURE-----")
	raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil || !bytes.HasPrefix(raw, []byte("SSHSIG")) {
		t.Fatalf("not an SSH SIGNATURE: %v", err)
	}
	rd := NewReader(raw[6:])
	version, pk, namespace, reserved, hashAlg, sig := rd.Uint32(), rd.String(), rd.String(), rd.String(), rd.String(), rd.String()
	if !rd.Done() || version != 1 || string(hashAlg) != "sha512" || !bytes.Equal(pk, key) {
		t.Fatalf("SSH SIGNATURE: version %d, hash %q, same key %v, %v", version, hashAlg, bytes.Equal(pk, key), rd.Err())
	}
	h := sha512.Sum512(msg)
	signed = []byte("SSHSIG")
	signed = AppendString(signed, namespace)
	signed = AppendString(signed, reserved)
	signed = AppendString(signed, hashAlg)
	return AppendString(signed, h[:]), sig
}
