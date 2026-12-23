package main

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/pbkdf2"
	"encoding/hex"
	"hash"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// approved runs f and fails unless the module's service indicator reports
// an approved service.
func approved(t *testing.T, name string, f func()) {
	t.Helper()
	resetServiceIndicator()
	if serviceIndicator() {
		t.Fatal("indicator set before the call")
	}
	f()
	if !serviceIndicator() {
		t.Errorf("%s: the module does not report an approved service", name)
	}
}

// The examples of SP 800-38B, as published by NIST.
func TestCMACKDFVectors(t *testing.T) {
	msg := unhex(t, "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"+
		"30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710")
	for _, v := range []struct {
		key  string
		tags map[int]string
	}{
		{"2b7e151628aed2a6abf7158809cf4f3c", map[int]string{
			0: "bb1d6929e95937287fa37d129b756746", 16: "070a16b46b4d4144f79bdd9dd04a287c",
			40: "dfa66747de9ae63030ca32611497c827", 64: "51f0bebf7e3b9d92fc49741779363cfe"}},
		{"603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", map[int]string{
			0: "028962f61b7bf89efc6b551f4667d983", 16: "28a7023f452e8f82bd4bf28d8c37c35c",
			40: "aaf3d8f1de5640c232f5b169b9c911e6", 64: "e1992190549f6ed5696a2c056c315410"}},
	} {
		c, err := newModuleCMAC(unhex(t, v.key))
		if err != nil {
			t.Fatal(err)
		}
		for n, want := range v.tags {
			approved(t, "CMAC", func() {
				if got := c.mac(msg[:n]); hex.EncodeToString(got[:]) != want {
					t.Errorf("CMAC of %d bytes: %x, want %s", n, got, want)
				}
			})
		}
	}
}

// KBKDF equals SP 800-108 counter mode computed from CMAC.
func TestCMACKDFCounter(t *testing.T) {
	context := [12]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	for _, n := range []int{16, 24, 32} {
		key := bytes.Repeat([]byte{0x42}, n)
		c, err := newModuleCMAC(key)
		if err != nil {
			t.Fatal(err)
		}
		var want []byte
		for i := byte(1); i <= 2; i++ {
			k := c.mac(append([]byte{0, i, 0x58, 0}, context[:]...))
			want = append(want, k[:]...)
		}
		approved(t, "counter KDF", func() {
			got, err := moduleCounterKDF(key, 0x58, context)
			if err != nil || !bytes.Equal(got[:], want) {
				t.Errorf("AES-%d: %x (%v), want %x", n*8, got, err, want)
			}
		})
	}
	if _, err := moduleCounterKDF(make([]byte, 15), 0, context); err == nil {
		t.Error("a 15-byte key was accepted")
	}
}

// HMAC, HKDF and PBKDF2 are approved with every hash approvedDigest allows.
func TestCMACKDFHashes(t *testing.T) {
	key, salt := bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{9}, 16)
	for _, name := range []string{"SHA2-224", "SHA2-256", "SHA2-384", "SHA2-512", "SHA2-512/224",
		"SHA2-512/256", "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512"} {
		fn, ok := approvedDigest(name)
		if !ok {
			t.Fatalf("%s is not accepted", name)
		}
		h := hmacHashFromName(name)
		if h.Size() != fn().Size() || hmacHashNew(h).BlockSize() != fn().BlockSize() {
			t.Fatalf("%s: HMAC selects %v", name, h)
		}
		approved(t, "HMAC "+name, func() {
			m := hmac.New(func() hash.Hash { return hmacHashNew(h) }, key)
			m.Write(salt)
			m.Sum(nil)
		})
		approved(t, "HKDF "+name, func() {
			if _, err := hkdf.Key(fn, key, salt, "info", 48); err != nil {
				t.Error(err)
			}
		})
		approved(t, "PBKDF2 "+name, func() {
			if _, err := pbkdf2.Key(fn, "password", salt, 2, 32); err != nil {
				t.Error(err)
			}
		})
	}
}

func TestCMACKDFCSHAKE(t *testing.T) {
	for _, v := range []int{128, 256} {
		for _, custom := range []string{"", "Email Signature"} {
			c := &cshakeCtx{variant: v}
			c.reset()
			c.s = custom
			approved(t, "cSHAKE", func() {
				c.shake().Write([]byte{0, 1, 2, 3})
				c.shake().Read(make([]byte, c.xoflen))
			})
		}
	}
}
