//go:build fips140v1.0

package main

// The module's AES-CMAC and SP 800-108 counter-mode KDF, by linkname.
//
// No standard library API exports either service, so the provider binds the
// module's own functions, at the path of the validated version. A toolchain
// whose module lacks them fails to link, and testdata/cmac_kdf.c compares
// their results with the default provider's.

import (
	"crypto/aes"
	"reflect"
	"unsafe"
)

const moduleAESPath = "crypto/internal/fips140/v1.0.0-c2097c7c/aes"

//go:linkname gcmNewCMAC crypto/internal/fips140/v1.0.0-c2097c7c/aes/gcm.NewCMAC
func gcmNewCMAC(b unsafe.Pointer) unsafe.Pointer

//go:linkname gcmCMACMAC crypto/internal/fips140/v1.0.0-c2097c7c/aes/gcm.(*CMAC).MAC
func gcmCMACMAC(c unsafe.Pointer, m []byte) [16]byte

//go:linkname gcmNewCounterKDF crypto/internal/fips140/v1.0.0-c2097c7c/aes/gcm.NewCounterKDF
func gcmNewCounterKDF(b unsafe.Pointer) unsafe.Pointer

//go:linkname gcmCounterKDFDeriveKey crypto/internal/fips140/v1.0.0-c2097c7c/aes/gcm.(*CounterKDF).DeriveKey
func gcmCounterKDFDeriveKey(k unsafe.Pointer, label byte, context [12]byte) [32]byte

// moduleAESBlock returns the *aes.Block that crypto/aes wraps, which is what
// the functions above take. Any other type is refused.
func moduleAESBlock(key []byte) (unsafe.Pointer, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	v := reflect.ValueOf(b)
	if t := v.Type(); t.Kind() != reflect.Pointer || t.Elem().Name() != "Block" || t.Elem().PkgPath() != moduleAESPath {
		return nil, errNoModuleCMAC
	}
	return v.UnsafePointer(), nil
}

// moduleCMAC is a keyed *gcm.CMAC. MAC does not change it.
type moduleCMAC struct{ p unsafe.Pointer }

func newModuleCMAC(key []byte) (*moduleCMAC, error) {
	b, err := moduleAESBlock(key)
	if err != nil {
		return nil, err
	}
	return &moduleCMAC{gcmNewCMAC(b)}, nil
}

func (c *moduleCMAC) mac(m []byte) [16]byte { return gcmCMACMAC(c.p, m) }

func moduleCounterKDF(key []byte, label byte, context [12]byte) ([32]byte, error) {
	b, err := moduleAESBlock(key)
	if err != nil {
		return [32]byte{}, err
	}
	return gcmCounterKDFDeriveKey(gcmNewCounterKDF(b), label, context), nil
}
