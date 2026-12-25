package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/fips140"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"testing"
)

// Every call this file's production code makes must be approved by the
// module's own indicator (SP Table 12).
func TestAESServiceIndicator(t *testing.T) {
	if !fips140.Enabled() {
		t.Skip("the indicator has no meaning outside FIPS mode")
	}
	buf, iv := make([]byte, 64), make([]byte, aesBlock)
	want := func(name string, approved bool, fn func()) {
		t.Helper()
		resetServiceIndicator()
		fn()
		if got := serviceIndicator(); got != approved {
			t.Errorf("%s: approved = %v, want %v", name, got, approved)
		}
	}
	for _, size := range []int{16, 24, 32} {
		block, err := aes.NewCipher(testKey[:size])
		if err != nil {
			t.Fatal(err)
		}
		want("CBC encrypt", true, func() { cipher.NewCBCEncrypter(block, iv).CryptBlocks(buf, buf) })
		want("CBC decrypt", true, func() { cipher.NewCBCDecrypter(block, iv).CryptBlocks(buf, buf) })
		want("CTR", true, func() { newCTRStream(block, iv).xor(buf, buf) })
		var nonce, sealed []byte
		want("GCM seal, generated nonce", true, func() {
			r, err := newTLS13GCM(testKey[:size]).randomNonces()
			if err != nil {
				t.Fatal(err)
			}
			nonce, sealed, _ = r.seal(nil, buf, testAAD)
		})
		data, tag := sealed[:len(buf)], sealed[len(buf):]
		want("GCM open", true, func() {
			pt := make([]byte, len(data))
			if err := gcmOpen(block, pt, nonce, data, tag, testAAD); err != nil || !bytes.Equal(pt, buf) {
				t.Errorf("gcmOpen: %v", err)
			}
		})
		if !fips140.Enforced() {
			want("GCM open, 96-bit tag", true, func() {
				if err := gcmOpen(block, nil, nonce, data, tag[:12], testAAD); err != nil {
					t.Errorf("gcmOpen, short tag: %v", err)
				}
			})
			want("GCM seal, caller nonce (not used here)", false, func() {
				g, _ := cipher.NewGCM(block)
				g.Seal(nil, nonce, buf, nil)
			})
		}
	}
	want("SHA-224", true, func() { sha256.New224().Sum(nil) })
	want("SHA-512/224", true, func() { sha512.New512_224().Sum(nil) })
	want("SHA-512/256", true, func() { sha512.New512_256().Sum(nil) })
	want("DRBG", true, func() { _, _ = cryptorand.Read(buf) })
}

func TestAESCTRClone(t *testing.T) {
	block, _ := aes.NewCipher(testKey)
	iv := bytes.Repeat([]byte{0xff}, aesBlock) // the counter wraps at once
	want := make([]byte, 100)
	newCTRStream(block, iv).xor(want, want)
	for cut := 0; cut <= len(want); cut++ {
		s, got := newCTRStream(block, iv), make([]byte, len(want))
		s.xor(got[:cut], got[:cut])
		c := s.clone()
		c.xor(got[cut:], got[cut:])
		if !bytes.Equal(got, want) {
			t.Fatalf("a copy taken after %d bytes diverges", cut)
		}
	}
}

func TestAESOneNonceKind(t *testing.T) {
	g := newTLS13GCM(testKey)
	if _, err := g.randomNonces(); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Seal(recordNonce(0), []byte("x"), nil); err == nil {
		t.Error("a record was sealed under a key that uses generated nonces")
	}
	g = newTLS13GCM(testKey)
	if _, err := g.Seal(recordNonce(0), []byte("x"), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := g.randomNonces(); err == nil {
		t.Error("a key that sealed records switched to generated nonces")
	}
	if g.retire() {
		t.Error("a key that sealed records moved to TLS 1.2")
	}
	for i := 0; i < 200; i++ {
		g := newTLS13GCM(testKey)
		tls12, random := make(chan bool), make(chan bool)
		go func() { tls12 <- g.retire() }()
		go func() { _, err := g.randomNonces(); random <- err == nil }()
		if <-tls12 == <-random {
			t.Fatal("two ctx copies did not settle on exactly one kind of nonce")
		}
	}
	r := &randomGCM{seals: gcmMaxRandomSeals}
	if _, _, err := r.seal(nil, nil, nil); err == nil {
		t.Error("the limit of 2^32 generated nonces is not enforced")
	}
}
