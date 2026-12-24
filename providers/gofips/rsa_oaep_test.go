package main

import (
	"bytes"
	cryptoc "crypto"
	"crypto/fips140"
	cryptorand "crypto/rand"
	"crypto/rsa"
	"testing"
)

// Every key size and OAEP setting the adapter allows is an approved service
// by the module's own indicator.
func TestOAEPAndKeygenApproved(t *testing.T) {
	msg, label := []byte("a 32-byte key to be transported.."), []byte("label")
	for _, bits := range []int{2048, 3072, 4096} {
		resetServiceIndicator()
		k := rsaGenerate(bits, false)
		if k == nil || !serviceIndicator() {
			t.Fatalf("%d: key %v, approved %v", bits, k != nil, serviceIndicator())
		}
		if !oaepKey(k) || k.e != 65537 || len(k.priv.Primes) != 2 || k.priv.Validate() != nil {
			t.Errorf("%d: not a two-prime key with e = 65537 that OAEP accepts", bits)
		}
		for _, h := range oaepHashes {
			for _, mgf1 := range oaepHashes {
				if mgf1.md != h.md && bits != 2048 {
					continue
				}
				s := oaepSettings{pad: padOAEP, md: h.md, mgf1: mgf1.md, label: label}
				resetServiceIndicator()
				ct, err := oaepEncrypt(k, &s, msg)
				if err != nil || !serviceIndicator() {
					t.Errorf("%d %v/%v encrypt: err %v, approved %v", bits, h.md, mgf1.md, err, serviceIndicator())
				}
				resetServiceIndicator()
				pt, err := oaepDecrypt(k, &s, ct)
				if err != nil || !serviceIndicator() || !bytes.Equal(pt, msg) {
					t.Errorf("%d %v/%v decrypt: err %v, approved %v", bits, h.md, mgf1.md, err, serviceIndicator())
				}
			}
		}
	}
}

// SHA-1 and PKCS#1 v1.5, which the adapter refuses, are not approved
// services (under fips140=only crypto/rsa refuses them too).
func TestOAEPNonApprovedRefused(t *testing.T) {
	k := rsaGenerate(2048, false)
	for _, name := range []string{"SHA1", "SHA-1", "MD5", "SHAKE256", ""} {
		if oaepHash(name) != 0 {
			t.Errorf("%q accepted", name)
		}
	}
	for name, f := range map[string]func() error{
		"SHA-1": func() error {
			_, err := oaepEncrypt(k, &oaepSettings{md: cryptoc.SHA1}, []byte("x"))
			return err
		},
		"PKCS#1 v1.5": func() error {
			_, err := rsa.EncryptPKCS1v15(cryptorand.Reader, k.pub(), []byte("x"))
			return err
		},
	} {
		resetServiceIndicator()
		err := f()
		if fips140.Enforced() != (err != nil) || (err == nil && serviceIndicator()) {
			t.Errorf("%s: module: err %v, approved %v", name, err, serviceIndicator())
		}
	}
	// The indicator does not look at the MGF1 hash: with SHA-1 there it
	// reports approved, so only the adapter's own check refuses it.
	resetServiceIndicator()
	_, err := oaepEncrypt(k, &oaepSettings{md: cryptoc.SHA256, mgf1: cryptoc.SHA1}, []byte("x"))
	if fips140.Enforced() != (err != nil) || (err == nil && !serviceIndicator()) {
		t.Errorf("SHA-1 for MGF1: module: err %v, approved %v", err, serviceIndicator())
	}
}

// OAEP keys are limited to what CAVP tested, and RSA-PSS keys are for PSS.
func TestOAEPTestedKeysOnly(t *testing.T) {
	for _, c := range []struct {
		name string
		bits int
		e    int64
		pss  bool
		want bool
	}{{"2048", 2048, 65537, false, true}, {"2560", 2560, 65537, false, false}, {"e = 65539", 2048, 65539, false, false},
		{"RSA-PSS key", 2048, 65537, true, false}} {
		k, _ := genParts(t, c.bits/2, c.bits/2, c.e)
		k.pss = c.pss
		if oaepKey(k) != c.want {
			t.Errorf("%s: accepted %v, want %v", c.name, !c.want, c.want)
		}
	}
	if oaepKey(&rsaKey{}) {
		t.Error("an empty key accepted")
	}
}
