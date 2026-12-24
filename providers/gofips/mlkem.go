package main

// mlkem.go: ML-KEM-768 and ML-KEM-1024 (FIPS 203) as key types and KEMs, and
// the TLS 1.3 hybrid SecP384r1MLKEM1024. A hybrid's share is the EC point then
// the ML-KEM part, its secret the ECDH secret then the ML-KEM one.
//
// Private keys are held as the 64-byte seed, the only form crypto/mlkem takes:
// an expanded private key without its seed is refused. ML-KEM-512 is not in
// the module.

// #include <stdlib.h>
// #define OSSL_provider_init SUPPRESSED_OSSL_provider_init
// #include <openssl/core_dispatch.h>
// #undef OSSL_provider_init
// #include <openssl/core_names.h>
// #include "dispatch_abi_compat.h"
//
// extern const OSSL_PARAM gofips_mlkem_key_types[4];
// extern const OSSL_PARAM gofips_mlkem_keymgmt_params[7];
// extern const OSSL_PARAM gofips_mlkem_settable_params_tbl[2];
// extern const OSSL_PARAM gofips_mlkem_gen_settable_tbl[3];
// extern const OSSL_PARAM gofips_mlkem_no_params[1];
// extern int gofips_call_key_cb(OSSL_CALLBACK *cb, void *cbarg, const unsigned char *seed, size_t seedlen,
//                               const unsigned char *pub, size_t publen, const unsigned char *priv, size_t privlen);
import "C"

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	cryptorand "crypto/rand"
	"crypto/sha3"
	"crypto/subtle"
	"sync"
	"unsafe"
)

type kemDK interface {
	Bytes() []byte // the seed
	Decapsulate(ciphertext []byte) ([]byte, error)
}

type kemEK interface {
	Bytes() []byte
	Encapsulate() (sharedKey, ciphertext []byte)
}

type kemAlg struct {
	name          string
	bits, secBits int
	ekSize        int
	ctSize        int
	curve         *ecCurve // the EC half of a hybrid
	generate      func() (kemDK, kemEK, error)
	fromSeed      func([]byte) (kemDK, kemEK, error)
	newEK         func([]byte) (kemEK, error)
}

func gen768() (kemDK, kemEK, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, err
	}
	return dk, dk.EncapsulationKey(), nil
}

func seed768(b []byte) (kemDK, kemEK, error) {
	dk, err := mlkem.NewDecapsulationKey768(b)
	if err != nil {
		return nil, nil, err
	}
	return dk, dk.EncapsulationKey(), nil
}

func ek768(b []byte) (kemEK, error) { return mlkem.NewEncapsulationKey768(b) }

func gen1024() (kemDK, kemEK, error) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, nil, err
	}
	return dk, dk.EncapsulationKey(), nil
}

func seed1024(b []byte) (kemDK, kemEK, error) {
	dk, err := mlkem.NewDecapsulationKey1024(b)
	if err != nil {
		return nil, nil, err
	}
	return dk, dk.EncapsulationKey(), nil
}

func ek1024(b []byte) (kemEK, error) { return mlkem.NewEncapsulationKey1024(b) }

// kemAlgs is indexed by the variant dispatch_ed25519_mlkem.c passes.
var kemAlgs = []*kemAlg{
	{"ML-KEM-768", 768, 192, mlkem.EncapsulationKeySize768, mlkem.CiphertextSize768, nil, gen768, seed768, ek768},
	{"ML-KEM-1024", 1024, 256, mlkem.EncapsulationKeySize1024, mlkem.CiphertextSize1024, nil, gen1024, seed1024, ek1024},
	{"SecP384r1MLKEM1024", 1024, 256, mlkem.EncapsulationKeySize1024, mlkem.CiphertextSize1024, curveP384, gen1024, seed1024, ek1024},
}

// pointSize is the length of the EC half of a hybrid's share, 0 without one.
func (a *kemAlg) pointSize() int {
	if a.curve == nil {
		return 0
	}
	return 1 + 2*a.curve.size
}

func (a *kemAlg) secretSize() int {
	if a.curve == nil {
		return mlkem.SharedKeySize
	}
	return a.curve.size + mlkem.SharedKeySize
}

// kemMaterial does not change once set; ek nil means no key.
type kemMaterial struct {
	dk     kemDK
	ek     kemEK
	ecPriv *ecdh.PrivateKey
	ecPub  *ecdh.PublicKey
}

type kemKey struct {
	mu  sync.Mutex
	alg *kemAlg
	m   kemMaterial
}

func (k *kemKey) get() kemMaterial {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.m
}

// set fills an empty key.
func (k *kemKey) set(m kemMaterial) C.int {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.m.ek != nil {
		return 0
	}
	k.m = m
	return 1
}

func (m kemMaterial) public() []byte {
	if m.ek == nil {
		return nil
	}
	if m.ecPub == nil {
		return m.ek.Bytes()
	}
	return append(m.ecPub.Bytes(), m.ek.Bytes()...)
}

func (a *kemAlg) parsePublic(b []byte) (m kemMaterial, ok bool) {
	n := a.pointSize()
	if len(b) != n+a.ekSize {
		return m, false
	}
	var err error
	if a.curve != nil {
		if m.ecPub, err = a.curve.ecdh.NewPublicKey(b[:n]); err != nil {
			return m, false
		}
	}
	ek, err := a.newEK(b[n:])
	if err != nil {
		return m, false
	}
	m.ek = ek
	return m, true
}

func regGetKemKey(id uint64) *kemKey {
	k, _ := regGet(id).(*kemKey)
	return k
}

//export gofips_mlkem_keymgmt_new
func gofips_mlkem_keymgmt_new(variant C.int) C.uint64_t {
	return handleGuard(func() C.uint64_t { return C.uint64_t(regPut(&kemKey{alg: kemAlgs[variant]})) })
}

//export gofips_mlkem_keymgmt_free
func gofips_mlkem_keymgmt_free(keydata C.uint64_t) {
	if k := regGetKemKey(uint64(keydata)); k != nil {
		withLock(&k.mu, func() { k.m = kemMaterial{} })
	}
	regDel(uint64(keydata))
}

//export gofips_mlkem_keymgmt_has
func gofips_mlkem_keymgmt_has(keydata C.uint64_t, selection C.int) C.int {
	return opGuard(func() C.int {
		k := regGetKemKey(uint64(keydata))
		if k == nil {
			return 0
		}
		m := k.get()
		if (selection&selPrivate != 0 && m.dk == nil) || (selection&selPublic != 0 && m.ek == nil) {
			return 0
		}
		return 1
	})
}

// expandedMatches checks the parts of a FIPS 203 decapsulation key
// (dkPKE || ek || H(ek) || z) that the seed's key can be compared with. Go
// does not expose dkPKE, so a difference there passes; the key used is always
// the seed's.
func expandedMatches(dk, seed, ek []byte) bool {
	h := sha3.Sum256(ek)
	tail := append(append(append([]byte(nil), ek...), h[:]...), seed[32:]...)
	defer clear(tail)
	// dkPKE is as long as ek without its 32-byte rho.
	return len(dk) == len(ek)-32+len(tail) && subtle.ConstantTimeCompare(dk[len(ek)-32:], tail) == 1
}

// A hybrid key is ephemeral: it is generated, or set from a peer's share.
//
//export gofips_mlkem_keymgmt_import
func gofips_mlkem_keymgmt_import(keydata C.uint64_t, selection C.int, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int {
		k := regGetKemKey(uint64(keydata))
		if k == nil || params == nil || k.alg.curve != nil || selection&(selPrivate|selPublic) == 0 {
			return 0
		}
		var seed, expanded, pub []byte
		for i := 0; i < paramCount(params); i++ {
			p := paramAt(params, i)
			var dst *[]byte
			switch C.GoString(p.key) {
			case C.OSSL_PKEY_PARAM_ML_KEM_SEED:
				dst = &seed
			case C.OSSL_PKEY_PARAM_PRIV_KEY:
				dst = &expanded
			case C.OSSL_PKEY_PARAM_PUB_KEY:
				dst = &pub
			default:
				continue
			}
			if p.data_type != C.OSSL_PARAM_OCTET_STRING {
				return 0
			}
			*dst = getOctetParam(p)
		}
		if selection&selPrivate == 0 {
			seed, expanded = nil, nil
		}
		if seed == nil {
			m, ok := k.alg.parsePublic(pub)
			if expanded != nil || !ok {
				dbg("mlkem import REFUSED: no seed (expanded private key %v)", expanded != nil)
				return 0
			}
			return k.set(m)
		}
		dk, ek, err := k.alg.fromSeed(seed)
		if err != nil || (pub != nil && !bytes.Equal(pub, ek.Bytes())) ||
			(expanded != nil && !expandedMatches(expanded, seed, ek.Bytes())) {
			return 0
		}
		return k.set(kemMaterial{dk: dk, ek: ek})
	})
}

//export gofips_mlkem_keymgmt_export
func gofips_mlkem_keymgmt_export(keydata C.uint64_t, selection C.int, cb *C.OSSL_CALLBACK, cbarg *C.void) C.int {
	return opGuard(func() C.int {
		k := regGetKemKey(uint64(keydata))
		if k == nil || cb == nil || k.alg.curve != nil || selection&(selPrivate|selPublic) == 0 {
			return 0
		}
		m := k.get()
		if m.ek == nil {
			return 0
		}
		var seed []byte
		if selection&selPrivate != 0 && m.dk != nil {
			seed = m.dk.Bytes()
			defer clear(seed)
		}
		pubPtr, pubLen := bytesPtr(m.public())
		seedPtr, seedLen := bytesPtr(seed)
		return C.gofips_call_key_cb(cb, unsafe.Pointer(cbarg), seedPtr, seedLen, pubPtr, pubLen, nil, 0)
	})
}

//export gofips_mlkem_keymgmt_key_types
func gofips_mlkem_keymgmt_key_types(selection C.int) *C.OSSL_PARAM {
	if selection&(selPrivate|selPublic) == 0 {
		return nil
	}
	return &C.gofips_mlkem_key_types[0]
}

//export gofips_mlkem_keymgmt_get_params
func gofips_mlkem_keymgmt_get_params(keydata C.uint64_t, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int {
		k := regGetKemKey(uint64(keydata))
		if k == nil {
			return 0
		}
		if params == nil {
			return 1
		}
		m, a := k.get(), k.alg
		for i := 0; i < paramCount(params); i++ {
			p, ok := paramAt(params, i), true
			switch C.GoString(p.key) {
			case C.OSSL_PKEY_PARAM_BITS:
				ok = setUint32(p, uint64(a.bits))
			case C.OSSL_PKEY_PARAM_SECURITY_BITS:
				ok = setUint32(p, uint64(a.secBits))
			case C.OSSL_PKEY_PARAM_MAX_SIZE:
				ok = setUint32(p, uint64(a.ctSize+a.pointSize()))
			case C.OSSL_PKEY_PARAM_PUB_KEY, C.OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY:
				if m.ek != nil {
					ok = setOctetString(p, m.public())
				}
			case C.OSSL_PKEY_PARAM_ML_KEM_SEED:
				if m.dk != nil && a.curve == nil {
					seed := m.dk.Bytes()
					ok = setOctetString(p, seed)
					clear(seed)
				}
			}
			if !ok {
				return 0
			}
		}
		return 1
	})
}

//export gofips_mlkem_keymgmt_gettable_params
func gofips_mlkem_keymgmt_gettable_params(provctx *C.void) *C.OSSL_PARAM {
	_ = provctx
	return &C.gofips_mlkem_keymgmt_params[0]
}

// gofips_mlkem_keymgmt_set_params takes a TLS peer's share into an empty key.
//
//export gofips_mlkem_keymgmt_set_params
func gofips_mlkem_keymgmt_set_params(keydata C.uint64_t, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int {
		k := regGetKemKey(uint64(keydata))
		if k == nil {
			return 0
		}
		if params == nil {
			return 1
		}
		for i := 0; i < paramCount(params); i++ {
			p := paramAt(params, i)
			if C.GoString(p.key) != C.OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY {
				continue
			}
			if p.data_type != C.OSSL_PARAM_OCTET_STRING {
				return 0
			}
			m, ok := k.alg.parsePublic(getOctetParam(p))
			if !ok || k.set(m) == 0 {
				return 0
			}
		}
		return 1
	})
}

//export gofips_mlkem_keymgmt_settable_params
func gofips_mlkem_keymgmt_settable_params(provctx *C.void) *C.OSSL_PARAM {
	_ = provctx
	return &C.gofips_mlkem_settable_params_tbl[0]
}

//export gofips_mlkem_keymgmt_match
func gofips_mlkem_keymgmt_match(a, b C.uint64_t, selection C.int) C.int {
	return opGuard(func() C.int {
		k1, k2 := regGetKemKey(uint64(a)), regGetKemKey(uint64(b))
		if k1 == nil || k2 == nil || k1.alg != k2.alg {
			return 0
		}
		if selection&(selPrivate|selPublic) == 0 {
			return 1
		}
		p1, p2 := k1.get().public(), k2.get().public()
		if p1 == nil || !bytes.Equal(p1, p2) {
			return 0
		}
		return 1
	})
}

// Import, set and generation check a key, so one that is there is valid.
//
//export gofips_mlkem_keymgmt_validate
func gofips_mlkem_keymgmt_validate(keydata C.uint64_t, selection C.int, checkType C.int) C.int {
	return opGuard(func() C.int {
		_ = checkType
		return gofips_mlkem_keymgmt_has(keydata, selection)
	})
}

//export gofips_mlkem_keymgmt_dup
func gofips_mlkem_keymgmt_dup(keydata C.uint64_t, selection C.int) C.uint64_t {
	return handleGuard(func() C.uint64_t {
		k := regGetKemKey(uint64(keydata))
		if k == nil {
			return 0
		}
		m := k.get()
		switch {
		case selection&(selPrivate|selPublic) == 0:
			m = kemMaterial{}
		case selection&selPrivate == 0:
			m.dk, m.ecPriv = nil, nil
		}
		return C.uint64_t(regPut(&kemKey{alg: k.alg, m: m}))
	})
}

type kemGen struct {
	mu        sync.Mutex
	alg       *kemAlg
	selection C.int
	seed      []byte
}

func regGetKemGen(id uint64) *kemGen {
	g, _ := regGet(id).(*kemGen)
	return g
}

func (g *kemGen) setParams(params *C.OSSL_PARAM) bool {
	if params == nil {
		return true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for i := 0; i < paramCount(params); i++ {
		p := paramAt(params, i)
		switch C.GoString(p.key) {
		case C.OSSL_PKEY_PARAM_GROUP_NAME: // libssl sets it, empty or not
			var name string
			if !getUtf8Param(p, &name) || (name != "" && name != g.alg.name) {
				return false
			}
		case C.OSSL_PKEY_PARAM_ML_KEM_SEED:
			if g.alg.curve != nil || p.data_type != C.OSSL_PARAM_OCTET_STRING || p.data_size != mlkem.SeedSize {
				return false
			}
			clear(g.seed)
			g.seed = append([]byte(nil), getOctetParam(p)...)
		}
	}
	return true
}

//export gofips_mlkem_keymgmt_gen_init
func gofips_mlkem_keymgmt_gen_init(variant C.int, selection C.int, params *C.OSSL_PARAM) C.uint64_t {
	return handleGuard(func() C.uint64_t {
		g := &kemGen{alg: kemAlgs[variant], selection: selection}
		if !g.setParams(params) {
			return 0
		}
		return C.uint64_t(regPut(g))
	})
}

//export gofips_mlkem_keymgmt_gen_set_params
func gofips_mlkem_keymgmt_gen_set_params(genctx C.uint64_t, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int {
		if g := regGetKemGen(uint64(genctx)); g == nil || !g.setParams(params) {
			return 0
		}
		return 1
	})
}

//export gofips_mlkem_keymgmt_gen_settable_params
func gofips_mlkem_keymgmt_gen_settable_params(genctx C.uint64_t, provctx *C.void) *C.OSSL_PARAM {
	_, _ = genctx, provctx
	return &C.gofips_mlkem_gen_settable_tbl[0]
}

//export gofips_mlkem_keymgmt_gen
func gofips_mlkem_keymgmt_gen(genctx C.uint64_t, cb *C.OSSL_CALLBACK, cbarg *C.void) C.uint64_t {
	return handleGuard(func() C.uint64_t {
		_, _ = cb, cbarg
		g := regGetKemGen(uint64(genctx))
		if g == nil {
			return 0
		}
		g.mu.Lock()
		defer g.mu.Unlock()
		switch g.selection & (selPrivate | selPublic) {
		case 0: // parameters only: an empty key for a peer's share
			return C.uint64_t(regPut(&kemKey{alg: g.alg}))
		case selPublic:
			return 0
		}
		var m kemMaterial
		var err error
		if g.seed != nil {
			m.dk, m.ek, err = g.alg.fromSeed(g.seed)
			clear(g.seed) // single use
			g.seed = nil
		} else {
			m.dk, m.ek, err = g.alg.generate()
		}
		if err != nil {
			return 0
		}
		if g.alg.curve != nil {
			if m.ecPriv, err = g.alg.curve.ecdh.GenerateKey(cryptorand.Reader); err != nil {
				return 0
			}
			m.ecPub = m.ecPriv.PublicKey()
		}
		return C.uint64_t(regPut(&kemKey{alg: g.alg, m: m}))
	})
}

//export gofips_mlkem_keymgmt_gen_cleanup
func gofips_mlkem_keymgmt_gen_cleanup(genctx C.uint64_t) {
	if g := regGetKemGen(uint64(genctx)); g != nil {
		withLock(&g.mu, func() { clear(g.seed); g.seed = nil })
	}
	regDel(uint64(genctx))
}

// ---- KEM (OSSL_OP_KEM) ----

type kemCtx struct {
	mu    sync.Mutex
	key   *kemKey
	decap bool
}

func regGetKem(id uint64) *kemCtx {
	c, _ := regGet(id).(*kemCtx)
	return c
}

//export gofips_mlkem_kem_newctx
func gofips_mlkem_kem_newctx(provctx *C.void) C.uint64_t {
	return handleGuard(func() C.uint64_t {
		_ = provctx
		return C.uint64_t(regPut(&kemCtx{}))
	})
}

//export gofips_mlkem_kem_freectx
func gofips_mlkem_kem_freectx(kctx C.uint64_t) {
	regDel(uint64(kctx))
}

//export gofips_mlkem_kem_dupctx
func gofips_mlkem_kem_dupctx(kctx C.uint64_t) C.uint64_t {
	return handleGuard(func() C.uint64_t {
		c := regGetKem(uint64(kctx))
		if c == nil {
			return 0
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		return C.uint64_t(regPut(&kemCtx{key: c.key, decap: c.decap}))
	})
}

// kemParamsOK refuses the caller-chosen encapsulation randomness ("ikme"),
// which the module's approved service does not take.
func kemParamsOK(params *C.OSSL_PARAM) bool {
	if params == nil {
		return true
	}
	for i := 0; i < paramCount(params); i++ {
		if C.GoString(paramAt(params, i).key) == C.OSSL_KEM_PARAM_IKME {
			return false
		}
	}
	return true
}

func kemInit(kctx, provkey C.uint64_t, params *C.OSSL_PARAM, decap bool) C.int {
	c, k := regGetKem(uint64(kctx)), regGetKemKey(uint64(provkey))
	if c == nil || k == nil || !kemParamsOK(params) {
		return 0
	}
	if m := k.get(); m.ek == nil || (decap && m.dk == nil) {
		return 0
	}
	withLock(&c.mu, func() { c.key, c.decap = k, decap })
	return 1
}

//export gofips_mlkem_kem_encapsulate_init
func gofips_mlkem_kem_encapsulate_init(kctx C.uint64_t, provkey C.uint64_t, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int { return kemInit(kctx, provkey, params, false) })
}

//export gofips_mlkem_kem_decapsulate_init
func gofips_mlkem_kem_decapsulate_init(kctx C.uint64_t, provkey C.uint64_t, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int { return kemInit(kctx, provkey, params, true) })
}

func kemOp(kctx C.uint64_t, decap bool) (a *kemAlg, m kemMaterial) {
	c := regGetKem(uint64(kctx))
	if c == nil {
		return nil, m
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.key == nil || c.decap != decap {
		return nil, m
	}
	return c.key.alg, c.key.get()
}

// As the default provider: a NULL ct reports both lengths, and the lengths
// passed with buffers are their sizes.
//
//export gofips_mlkem_kem_encapsulate
func gofips_mlkem_kem_encapsulate(kctx C.uint64_t, ct *C.uchar, ctlen *C.size_t, secret *C.uchar, secretlen *C.size_t) C.int {
	return opGuard(func() C.int {
		a, m := kemOp(kctx, false)
		if a == nil || m.ek == nil {
			return 0
		}
		ctNeed, secNeed := C.size_t(a.ctSize+a.pointSize()), C.size_t(a.secretSize())
		if ct == nil {
			if ctlen == nil && secretlen == nil {
				return 0
			}
			if ctlen != nil {
				*ctlen = ctNeed
			}
			if secretlen != nil {
				*secretlen = secNeed
			}
			return 1
		}
		if secret == nil || ctlen == nil || secretlen == nil || *ctlen < ctNeed || *secretlen < secNeed {
			return 0
		}
		var share, z []byte
		if a.curve != nil {
			eph, err := a.curve.ecdh.GenerateKey(cryptorand.Reader)
			if err != nil {
				return 0
			}
			if z, err = eph.ECDH(m.ecPub); err != nil {
				return 0
			}
			share = eph.PublicKey().Bytes()
		}
		k, c := m.ek.Encapsulate()
		kemOut(ct, share, c)
		kemOut(secret, z, k)
		*ctlen, *secretlen = ctNeed, secNeed
		recordOp("kem")
		return 1
	})
}

// kemOut writes a then b to dst.
func kemOut(dst *C.uchar, a, b []byte) {
	out := unsafe.Slice((*byte)(unsafe.Pointer(dst)), len(a)+len(b))
	copy(out, a)
	copy(out[len(a):], b)
}

// A ciphertext of the right length that was not made for the key gives a
// secret that matches nothing, not an error (FIPS 203 implicit rejection).
//
//export gofips_mlkem_kem_decapsulate
func gofips_mlkem_kem_decapsulate(kctx C.uint64_t, secret *C.uchar, secretlen *C.size_t, ct *C.uchar, ctlen C.size_t) C.int {
	return opGuard(func() C.int {
		a, m := kemOp(kctx, true)
		if a == nil || m.dk == nil || secretlen == nil {
			return 0
		}
		need := C.size_t(a.secretSize())
		if secret == nil {
			*secretlen = need
			return 1
		}
		c, ok := input(ct, ctlen)
		n := a.pointSize()
		if !ok || len(c) != n+a.ctSize || *secretlen < need {
			return 0
		}
		var z []byte
		if a.curve != nil {
			peer, err := a.curve.ecdh.NewPublicKey(c[:n])
			if err != nil {
				return 0
			}
			if z, err = m.ecPriv.ECDH(peer); err != nil {
				return 0
			}
		}
		k, err := m.dk.Decapsulate(c[n:])
		if err != nil {
			return 0
		}
		kemOut(secret, z, k)
		*secretlen = need
		recordOp("kem")
		return 1
	})
}

//export gofips_mlkem_kem_set_ctx_params
func gofips_mlkem_kem_set_ctx_params(kctx C.uint64_t, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int {
		if regGetKem(uint64(kctx)) == nil || !kemParamsOK(params) {
			return 0
		}
		return 1
	})
}

//export gofips_mlkem_kem_settable_ctx_params
func gofips_mlkem_kem_settable_ctx_params(kctx C.uint64_t, provctx *C.void) *C.OSSL_PARAM {
	_, _ = kctx, provctx
	return &C.gofips_mlkem_no_params[0]
}
