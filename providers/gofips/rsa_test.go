package main

import (
	cryptoc "crypto"
	"crypto/fips140"
	cryptorand "crypto/rand"
	"crypto/rsa"
	"math/big"
	"testing"
	_ "unsafe" // linkname
)

// The module's service indicator (SP Table 12), which the runtime keeps per
// goroutine: 0 unset, 1 non-approved, 2 approved.
//
//go:linkname setIndicator crypto/internal/fips140.setIndicator
func setIndicator(uint8)

//go:linkname getIndicator crypto/internal/fips140.getIndicator
func getIndicator() uint8

func resetServiceIndicator() { setIndicator(0) }
func serviceIndicator() bool { return getIndicator() == 2 }

// testPrime sets the top two bits, as rand.Prime does, which Go refuses
// under fips140=only.
func testPrime(t *testing.T, bits int) *big.Int {
	b := make([]byte, (bits+7)/8)
	shift := uint(len(b)*8 - bits)
	for {
		if _, err := cryptorand.Read(b); err != nil {
			t.Fatal(err)
		}
		b[0] |= 0xC0
		b[len(b)-1] |= 1
		p := new(big.Int).SetBytes(b)
		p.Rsh(p, shift).SetBit(p, 0, 1)
		if p.ProbablyPrime(20) {
			return p
		}
	}
}

func genParts(t *testing.T, pBits, qBits int, e int64) (*rsaKey, []*big.Int) {
	t.Helper()
	one, be := big.NewInt(1), big.NewInt(e)
	for {
		p, q := testPrime(t, pBits), testPrime(t, qBits)
		p1, q1 := new(big.Int).Sub(p, one), new(big.Int).Sub(q, one)
		d := new(big.Int).ModInverse(be, new(big.Int).Mul(p1, q1))
		if d == nil {
			continue
		}
		return &rsaKey{n: new(big.Int).Mul(p, q), e: int(e)},
			[]*big.Int{d, p, q, new(big.Int).Mod(d, p1), new(big.Int).Mod(d, q1), new(big.Int).ModInverse(q, p)}
	}
}

// Every signature the adapter allows is an approved service by the module's
// own indicator.
func TestRSASignApproved(t *testing.T) {
	for _, bits := range []int{2048, 3072, 4096} {
		k, v := genParts(t, bits/2, bits/2, 65537)
		priv := rsaPrivate(k, v)
		if priv == nil {
			t.Fatalf("%d: key refused", bits)
		}
		for _, md := range []cryptoc.Hash{cryptoc.SHA224, cryptoc.SHA256, cryptoc.SHA384, cryptoc.SHA512} {
			digest := make([]byte, md.Size())
			resetServiceIndicator()
			if _, err := rsa.SignPKCS1v15(nil, priv, md, digest); err != nil || !serviceIndicator() {
				t.Errorf("%d %v PKCS#1 v1.5: err %v, approved %v", bits, md, err, serviceIndicator())
			}
			for _, salt := range []int{saltDigest, saltAuto, md.Size()} {
				resetServiceIndicator()
				_, err := rsa.SignPSS(cryptorand.Reader, priv, md, digest, pssOptions(md, 0, salt))
				if err != nil || !serviceIndicator() {
					t.Errorf("%d %v PSS salt %d: err %v, approved %v", bits, md, salt, err, serviceIndicator())
				}
			}
		}
	}
}

// What the adapter refuses, the module signs with but reports as
// non-approved (under fips140=only crypto/rsa refuses it too).
func TestRSASignNonApprovedRefused(t *testing.T) {
	for _, c := range []struct {
		name   string
		pb, qb int
		e      int64
	}{{"1024-bit modulus", 512, 512, 65537}, {"e = 257", 1024, 1024, 257}, {"primes of different lengths", 1040, 1008, 65537}} {
		k, v := genParts(t, c.pb, c.qb, c.e)
		if rsaPrivate(k, v) != nil {
			t.Errorf("%s: accepted", c.name)
		}
		raw := &rsa.PrivateKey{PublicKey: *k.pub(), D: v[0], Primes: v[1:3]}
		resetServiceIndicator()
		_, err := rsa.SignPKCS1v15(nil, raw, cryptoc.SHA256, make([]byte, 32))
		if fips140.Enforced() != (err != nil) || (err == nil && serviceIndicator()) {
			t.Errorf("%s: module: err %v, approved %v", c.name, err, serviceIndicator())
		}
	}
	k, v := genParts(t, 1024, 1024, 65537)
	for _, salt := range []int{33, saltMax, 0} {
		if pssOptions(cryptoc.SHA256, 0, salt) != nil {
			t.Errorf("PSS salt %d accepted", salt)
		}
	}
	resetServiceIndicator()
	_, err := rsa.SignPSS(cryptorand.Reader, rsaPrivate(k, v), cryptoc.SHA256, make([]byte, 32), &rsa.PSSOptions{SaltLength: 33})
	if fips140.Enforced() != (err != nil) || (err == nil && serviceIndicator()) {
		t.Errorf("33-byte salt: module: err %v, approved %v", err, serviceIndicator())
	}
}

// Only the moduli CAVP tested make a private key, though the module approves
// others.
func TestRSASignTestedSizesOnly(t *testing.T) {
	for _, bits := range []int{2050, 2560, 6144} {
		k, v := genParts(t, bits/2, bits/2, 65537)
		if rsaPrivate(k, v) != nil {
			t.Errorf("%d bits: accepted", bits)
		}
	}
}

// Freeing a key zeroes its own values, not a duplicate's.
func TestRSAPrivateZeroed(t *testing.T) {
	k, v := genParts(t, 1024, 1024, 65537)
	a := rsaPrivate(k, v)
	b := dupRsaPrivate(a)
	vals := rsaSecrets(a)
	wipeBNs(vals)
	for i, x := range vals {
		for _, w := range x.Bits() {
			if w != 0 {
				t.Fatalf("value %d not zeroed", i)
			}
		}
		if rsaSecrets(b)[i].Cmp(v[i]) != 0 {
			t.Fatalf("value %d of the duplicate changed", i)
		}
	}
	if _, err := rsa.SignPKCS1v15(nil, b, cryptoc.SHA256, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
}
