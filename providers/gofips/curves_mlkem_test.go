package main

// The module's service indicator for each curve, hash, Ed25519 variant and
// ML-KEM parameter set the provider serves. Under fips140=on it is the only
// sign that a service was not approved.

import (
	cryptoc "crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/fips140"
	"crypto/mlkem"
	cryptorand "crypto/rand"
	"crypto/sha512"
	"testing"
)

func approvedOK(t *testing.T, name string, f func() error) {
	t.Helper()
	resetServiceIndicator()
	if err := f(); err != nil || !serviceIndicator() {
		t.Errorf("%s: err %v, approved %v", name, err, serviceIndicator())
	}
}

func TestCurvesECDSAApproved(t *testing.T) {
	for _, cv := range ecCurves {
		var priv *ecdsa.PrivateKey
		approvedOK(t, cv.name+" key generation", func() (err error) {
			priv, err = ecdsa.GenerateKey(cv.ec, cryptorand.Reader)
			return err
		})
		if priv == nil {
			continue
		}
		for _, h := range ecdsaHashes {
			digest := h.md.New().Sum(nil)
			var sig []byte
			approvedOK(t, cv.name+" "+h.names[0]+" sign", func() (err error) {
				sig, err = ecdsa.SignASN1(cryptorand.Reader, priv, digest)
				return err
			})
			approvedOK(t, cv.name+" "+h.names[0]+" deterministic sign", func() error {
				_, err := priv.Sign(nil, digest, h.md)
				return err
			})
			approvedOK(t, cv.name+" "+h.names[0]+" verify", func() error {
				if !ecdsa.VerifyASN1(&priv.PublicKey, digest, sig) {
					t.Errorf("%s %s: signature does not verify", cv.name, h.names[0])
				}
				return nil
			})
		}
	}
}

func TestCurvesECDHApproved(t *testing.T) {
	n := 0
	for _, cv := range ecCurves {
		if cv.ecdh == nil {
			continue
		}
		n++
		var a, b *ecdh.PrivateKey
		approvedOK(t, cv.name+" key generation", func() (err error) {
			a, err = cv.ecdh.GenerateKey(cryptorand.Reader)
			return err
		})
		b, err := cv.ecdh.GenerateKey(cryptorand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		approvedOK(t, cv.name+" ECDH", func() error { _, err := a.ECDH(b.PublicKey()); return err })
	}
	if n != 3 || curveP224.ecdh != nil {
		t.Errorf("%d ECDH curves", n)
	}
}

func TestCurvesEd25519Approved(t *testing.T) {
	var priv ed25519.PrivateKey
	var pub ed25519.PublicKey
	approvedOK(t, "Ed25519 key generation", func() (err error) {
		pub, priv, err = ed25519.GenerateKey(cryptorand.Reader)
		return err
	})
	msg, digest := []byte("message"), sha512.Sum512([]byte("message"))
	for _, c := range []struct {
		name string
		in   []byte
		opts *ed25519.Options
	}{
		{"Ed25519", msg, &ed25519.Options{}},
		{"Ed25519ph", digest[:], &ed25519.Options{Hash: cryptoc.SHA512}},
		{"Ed25519ph with a context", digest[:], &ed25519.Options{Hash: cryptoc.SHA512, Context: "context"}},
	} {
		var sig []byte
		approvedOK(t, c.name+" sign", func() (err error) { sig, err = priv.Sign(nil, c.in, c.opts); return err })
		approvedOK(t, c.name+" verify", func() error { return ed25519.VerifyWithOptions(pub, c.in, sig, c.opts) })
	}
	// Ed25519ctx, which the provider refuses.
	resetServiceIndicator()
	_, err := priv.Sign(nil, msg, &ed25519.Options{Context: "context"})
	if fips140.Enforced() != (err != nil) || (err == nil && serviceIndicator()) {
		t.Errorf("Ed25519ctx: err %v, approved %v", err, serviceIndicator())
	}
}

func TestCurvesMLKEMApproved(t *testing.T) {
	var ct, k1, k2 []byte
	var dk768 *mlkem.DecapsulationKey768
	approvedOK(t, "ML-KEM-768 key generation", func() (err error) { dk768, err = mlkem.GenerateKey768(); return err })
	approvedOK(t, "ML-KEM-768 encapsulate", func() error { k1, ct = dk768.EncapsulationKey().Encapsulate(); return nil })
	approvedOK(t, "ML-KEM-768 decapsulate", func() (err error) { k2, err = dk768.Decapsulate(ct); return err })
	if string(k1) != string(k2) {
		t.Error("ML-KEM-768: secrets differ")
	}
	var dk1024 *mlkem.DecapsulationKey1024
	approvedOK(t, "ML-KEM-1024 key generation", func() (err error) { dk1024, err = mlkem.GenerateKey1024(); return err })
	approvedOK(t, "ML-KEM-1024 encapsulate", func() error { k1, ct = dk1024.EncapsulationKey().Encapsulate(); return nil })
	approvedOK(t, "ML-KEM-1024 decapsulate", func() (err error) { k2, err = dk1024.Decapsulate(ct); return err })
	if string(k1) != string(k2) {
		t.Error("ML-KEM-1024: secrets differ")
	}
}
