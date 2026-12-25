package main

// rsa_gen.go: RSA key generation, FIPS 186-5 probable primes
// (crypto/rsa.GenerateKey), with the parameters CAVP tested: moduli of 2048,
// 3072 and 4096 bits, e = 65537, two primes. Anything else is refused.

// #define OSSL_provider_init SUPPRESSED_OSSL_provider_init
// #include <openssl/core_dispatch.h>
// #undef OSSL_provider_init
// #include <openssl/core_names.h>
// #include <openssl/params.h>
//
// extern const OSSL_PARAM gofips_rsa_gen_settable_tbl[5];
import "C"

import (
	cryptorand "crypto/rand"
	"crypto/rsa"
)

const rsaExponent = 65537

type rsaGenCtx struct {
	bits int
	pss  bool
}

func rsaGenInit(selection C.int, params *C.OSSL_PARAM, pss bool) C.uint64_t {
	g := &rsaGenCtx{bits: 2048, pss: pss} // OpenSSL's default size
	if selection&(selPrivate|selPublic) == 0 || !g.set(params) {
		return 0
	}
	return C.uint64_t(regPut(g))
}

//export gofips_rsa_keymgmt_gen_init
func gofips_rsa_keymgmt_gen_init(provctx *C.void, selection C.int, params *C.OSSL_PARAM) C.uint64_t {
	return handleGuard(func() C.uint64_t { return rsaGenInit(selection, params, false) })
}

//export gofips_rsa_pss_keymgmt_gen_init
func gofips_rsa_pss_keymgmt_gen_init(provctx *C.void, selection C.int, params *C.OSSL_PARAM) C.uint64_t {
	return handleGuard(func() C.uint64_t { return rsaGenInit(selection, params, true) })
}

// set applies params, or changes nothing and returns false.
func (g *rsaGenCtx) set(params *C.OSSL_PARAM) bool {
	if params == nil {
		return true
	}
	bits := g.bits
	for i := 0; i < paramCount(params); i++ {
		p := paramAt(params, i)
		if p.key == nil {
			break
		}
		var v uint64
		switch C.GoString(p.key) {
		case C.OSSL_PKEY_PARAM_RSA_BITS:
			if !getUintParam(p, &v) || v > 4096 || !testedSize(int(v)) {
				return false
			}
			bits = int(v)
		case C.OSSL_PKEY_PARAM_RSA_PRIMES:
			if !getUintParam(p, &v) || v != 2 {
				return false
			}
		case C.OSSL_PKEY_PARAM_RSA_E, "pubexp":
			// ClickHouse says "pubexp", which OpenSSL's provider ignores.
			if e := bnFromParam(p); e == nil || !e.IsInt64() || e.Int64() != rsaExponent {
				return false
			}
		default:
			// RSA-PSS restrictions, which would not be enforced, and
			// anything unknown.
			return false
		}
	}
	g.bits = bits
	return true
}

//export gofips_rsa_keymgmt_gen_set_params
func gofips_rsa_keymgmt_gen_set_params(genctx C.uint64_t, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int {
		if g, _ := regGet(uint64(genctx)).(*rsaGenCtx); g == nil || !g.set(params) {
			return 0
		}
		return 1
	})
}

//export gofips_rsa_keymgmt_gen_settable_params
func gofips_rsa_keymgmt_gen_settable_params(genctx C.uint64_t, provctx *C.void) *C.OSSL_PARAM {
	_ = genctx
	_ = provctx
	return &C.gofips_rsa_gen_settable_tbl[0]
}

func rsaGenerate(bits int, pss bool) *rsaKey {
	priv, err := rsa.GenerateKey(cryptorand.Reader, bits)
	if err != nil {
		return nil
	}
	k := &rsaKey{n: priv.N, e: priv.E, pss: pss, priv: priv}
	if !k.approved() || priv.N.BitLen() != bits {
		wipeBNs(rsaSecrets(priv))
		return nil
	}
	return k
}

//export gofips_rsa_keymgmt_gen
func gofips_rsa_keymgmt_gen(genctx C.uint64_t, cb *C.OSSL_CALLBACK, cbarg *C.void) C.uint64_t {
	return handleGuard(func() C.uint64_t {
		// The module reports no progress, so the callback is not called.
		_ = cb
		_ = cbarg
		g, _ := regGet(uint64(genctx)).(*rsaGenCtx)
		if g == nil {
			return 0
		}
		k := rsaGenerate(g.bits, g.pss)
		if k == nil {
			return 0
		}
		recordOp("rsa")
		return C.uint64_t(regPut(k))
	})
}

//export gofips_rsa_keymgmt_gen_cleanup
func gofips_rsa_keymgmt_gen_cleanup(genctx C.uint64_t) {
	regDel(uint64(genctx))
}
