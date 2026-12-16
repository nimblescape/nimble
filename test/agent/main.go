// Command agent is an SSH agent for test/host.sh with software keys of the post-quantum
// types that OpenSSH's own ssh-agent doesn't have: ssh-mldsa87-p384 (ML-DSA-87 + ECDSA
// P-384) and ssh-mldsa44-ed25519 (ML-DSA-44 + Ed25519). On the hosts these keys stand in
// for the keys of a Mac, which nimble agent forwards.
//
//	agent -dir DIR
//
// It makes both keys, writes their public lines to DIR/mldsa87-p384.pub and
// DIR/mldsa44-ed25519.pub, serves the agent protocol on DIR/sock and writes one line to
// DIR/log for each request: "list", or "sign TYPE". It never ends by itself.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync"

	"github.com/nimblescape/nimble/seal"
)

const (
	agentFailure          = 5
	agentRequestIdentites = 11
	agentIdentitiesAnswer = 12
	agentSignRequest      = 13
	agentSignResponse     = 14
	maxMessage            = 256 * 1024
)

type key struct {
	typ  string
	blob []byte
	sign func(data []byte) ([]byte, error)
}

func main() {
	dir := flag.String("dir", "", "folder for the public keys, the socket and the log")
	flag.Parse()
	if *dir == "" {
		log.Fatal("usage: agent -dir DIR")
	}
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		log.Fatal(err)
	}
	keys := []key{mldsa87P384(), mldsa44Ed25519()}
	for _, k := range keys {
		line := k.typ + " " + base64.StdEncoding.EncodeToString(k.blob) + " host-test-agent\n"
		if err := os.WriteFile(filepath.Join(*dir, k.typ[len("ssh-"):]+".pub"), []byte(line), 0o644); err != nil {
			log.Fatal(err)
		}
	}
	logFile, err := os.OpenFile(filepath.Join(*dir, "log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		log.Fatal(err)
	}
	l, err := net.Listen("unix", filepath.Join(*dir, "sock"))
	if err != nil {
		log.Fatal(err)
	}
	var mu sync.Mutex
	note := func(s string) {
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprintln(logFile, s)
	}
	for {
		c, err := l.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go serve(c, keys, note)
	}
}

func serve(c net.Conn, keys []key, note func(string)) {
	defer c.Close()
	for {
		var head [4]byte
		if _, err := io.ReadFull(c, head[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint32(head[:])
		if n == 0 || n > maxMessage {
			return
		}
		req := make([]byte, n)
		if _, err := io.ReadFull(c, req); err != nil {
			return
		}
		if _, err := c.Write(appendString(nil, answer(req, keys, note))); err != nil {
			return
		}
	}
}

func answer(req []byte, keys []key, note func(string)) []byte {
	switch req[0] {
	case agentRequestIdentites:
		note("list")
		ans := binary.BigEndian.AppendUint32([]byte{agentIdentitiesAnswer}, uint32(len(keys)))
		for _, k := range keys {
			ans = appendString(appendString(ans, k.blob), []byte("host-test-agent"))
		}
		return ans
	case agentSignRequest:
		blob, rest, err := readString(req[1:])
		if err != nil {
			break
		}
		data, _, err := readString(rest)
		if err != nil {
			break
		}
		for _, k := range keys {
			if bytes.Equal(k.blob, blob) {
				sig, err := k.sign(data)
				if err != nil {
					note("sign " + k.typ + " failed: " + err.Error())
					break
				}
				note("sign " + k.typ)
				return appendString([]byte{agentSignResponse}, sig)
			}
		}
	}
	return []byte{agentFailure}
}

func mldsa87P384() key {
	pq, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		log.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	q, err := ec.PublicKey.Bytes()
	if err != nil {
		log.Fatal(err)
	}
	pub := seal.CompositeKey{MLDSA: pq.PublicKey().Bytes(), P384: q}
	return key{seal.CompositeType, pub.Blob(), func(data []byte) ([]byte, error) {
		m := seal.CompositeMessage(data)
		pqSig, err := pq.Sign(nil, m, &mldsa.Options{Context: seal.CompositeLabel})
		if err != nil {
			return nil, err
		}
		h := sha512.Sum384(m)
		r, s, err := ecdsa.Sign(rand.Reader, ec, h[:])
		if err != nil {
			return nil, err
		}
		rs := make([]byte, 96)
		r.FillBytes(rs[:48])
		s.FillBytes(rs[48:])
		return seal.CompositeSignature(pqSig, rs)
	}}
}

func mldsa44Ed25519() key {
	priv, err := seal.NewMLDSA44Ed25519()
	if err != nil {
		log.Fatal(err)
	}
	pub, err := seal.MLDSA44Ed25519Public(priv)
	if err != nil {
		log.Fatal(err)
	}
	return key{seal.MLDSA44Ed25519Type, pub.Blob(), func(data []byte) ([]byte, error) {
		return seal.SignMLDSA44Ed25519(priv, pub, data)
	}}
}

func appendString(b, s []byte) []byte {
	return append(binary.BigEndian.AppendUint32(b, uint32(len(s))), s...)
}

func readString(b []byte) ([]byte, []byte, error) {
	if len(b) < 4 || uint64(len(b)-4) < uint64(binary.BigEndian.Uint32(b)) {
		return nil, nil, errors.New("short data")
	}
	n := binary.BigEndian.Uint32(b)
	return b[4 : 4+n], b[4+n:], nil
}
