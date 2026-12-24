package main

// ec_curves.go: the curves of the EC key type and the hashes of ECDSA, as the
// module's CAVP certificates list them (SP 5247 Table 6): P-224, P-256, P-384
// and P-521, with SHA-2 and SHA-3. P-224 has no ECDH here: the module has
// KAS-ECC-SSC on it, but Go's crypto/ecdh does not expose it.

// #include <stdlib.h>
// #include <openssl/core_dispatch.h>
// #include <openssl/core_names.h>
// #include "dispatch_abi_compat.h"
import "C"

import (
	cryptoc "crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	_ "crypto/sha256" // the hashes below, for crypto.Hash.New
	_ "crypto/sha3"
	_ "crypto/sha512"
	"hash"
	"strings"
	"unsafe"
)

type ecCurve struct {
	name    string   // OpenSSL group name
	cname   *C.char  // the same, for C callers
	aliases []string // other names OpenSSL accepts
	size    int      // scalar and coordinate length in bytes
	bits    int
	ec      elliptic.Curve
	ecdh    ecdh.Curve // nil: no key exchange
	maxSig  int        // largest DER-encoded ECDSA signature
	secBits int
}

var (
	curveP224 = &ecCurve{"secp224r1", C.CString("secp224r1"), []string{"P-224"}, 28, 224, elliptic.P224(), nil, 64, 112}
	curveP256 = &ecCurve{"prime256v1", C.CString("prime256v1"), []string{"P-256", "secp256r1"}, 32, 256, elliptic.P256(), ecdh.P256(), 72, 128}
	curveP384 = &ecCurve{"secp384r1", C.CString("secp384r1"), []string{"P-384"}, 48, 384, elliptic.P384(), ecdh.P384(), 104, 192}
	curveP521 = &ecCurve{"secp521r1", C.CString("secp521r1"), []string{"P-521"}, 66, 521, elliptic.P521(), ecdh.P521(), 139, 256}

	ecCurves = []*ecCurve{curveP224, curveP256, curveP384, curveP521}
)

func curveByName(name string) *ecCurve {
	for _, c := range ecCurves {
		if name == c.name {
			return c
		}
		for _, a := range c.aliases {
			if name == a {
				return c
			}
		}
	}
	return nil
}

// curveByPointLen is the curve whose uncompressed points have n bytes.
func curveByPointLen(n int) *ecCurve {
	for _, c := range ecCurves {
		if n == 1+2*c.size {
			return c
		}
	}
	return nil
}

// ecdsaHashes: the names OpenSSL uses, upper case, the first one canonical.
var ecdsaHashes = []struct {
	md    cryptoc.Hash
	names []string
}{
	{cryptoc.SHA224, []string{"SHA2-224", "SHA-224", "SHA224"}},
	{cryptoc.SHA256, []string{"SHA2-256", "SHA-256", "SHA256"}},
	{cryptoc.SHA384, []string{"SHA2-384", "SHA-384", "SHA384"}},
	{cryptoc.SHA512, []string{"SHA2-512", "SHA-512", "SHA512"}},
	{cryptoc.SHA512_224, []string{"SHA2-512/224", "SHA-512/224", "SHA512-224"}},
	{cryptoc.SHA512_256, []string{"SHA2-512/256", "SHA-512/256", "SHA512-256"}},
	{cryptoc.SHA3_224, []string{"SHA3-224"}},
	{cryptoc.SHA3_256, []string{"SHA3-256"}},
	{cryptoc.SHA3_384, []string{"SHA3-384"}},
	{cryptoc.SHA3_512, []string{"SHA3-512"}},
}

func ecdsaMDFromName(name string) cryptoc.Hash {
	name = strings.ToUpper(name)
	for _, h := range ecdsaHashes {
		for _, n := range h.names {
			if n == name {
				return h.md
			}
		}
	}
	return 0 // fail closed
}

func ecdsaMDName(md cryptoc.Hash) string {
	for _, h := range ecdsaHashes {
		if h.md == md {
			return h.names[0]
		}
	}
	return ""
}

// ecdsaCloneHash duplicates a running hash of type md.
func ecdsaCloneHash(md cryptoc.Hash, src hash.Hash) hash.Hash {
	m, ok := src.(interface{ MarshalBinary() ([]byte, error) })
	if !ok {
		return nil
	}
	state, err := m.MarshalBinary()
	if err != nil {
		return nil
	}
	dst := md.New()
	u, ok := dst.(interface{ UnmarshalBinary([]byte) error })
	if !ok || u.UnmarshalBinary(state) != nil {
		return nil
	}
	return dst
}

func ecdsaDigest(md cryptoc.Hash, tbs *C.uchar, tbslen C.size_t) []byte {
	if md == 0 {
		return nil
	}
	h := md.New()
	h.Write(unsafe.Slice((*byte)(unsafe.Pointer(tbs)), int(tbslen)))
	return h.Sum(nil)
}

// ecdsaSetParams applies the digest and nonce type, all of them or none.
// Nonce type 1 is deterministic ECDSA (FIPS 186-5, RFC 6979).
func ecdsaSetParams(s *sigCtx, params *C.OSSL_PARAM) bool {
	if params == nil {
		return true
	}
	md, nonce := s.md, s.nonce
	for i := 0; i < paramCount(params); i++ {
		p := paramAt(params, i)
		switch C.GoString(p.key) {
		case C.OSSL_SIGNATURE_PARAM_DIGEST:
			var name string
			if !getUtf8Param(p, &name) {
				return false
			}
			// A digest-sign operation keeps the digest it started with.
			if md = ecdsaMDFromName(name); md == 0 || (s.h != nil && md != s.md) {
				return false
			}
		case C.OSSL_SIGNATURE_PARAM_NONCE_TYPE:
			var v uint64
			if !getUintParam(p, &v) || v > 1 {
				return false
			}
			nonce = v
		case C.OSSL_SIGNATURE_PARAM_PROPERTIES, C.OSSL_SIGNATURE_PARAM_TLS_VERSION:
		default:
			return false
		}
	}
	s.md, s.nonce = md, nonce
	return true
}

func ecdsaSign(key *ecKey, md cryptoc.Hash, nonce uint64, digest []byte) ([]byte, error) {
	if nonce == 1 {
		return ecdsaPriv(key).Sign(nil, digest, md)
	}
	return ecdsa.SignASN1(cryptorand.Reader, ecdsaPriv(key), digest)
}

// ecdsaSignInto signs digest. A size query (sig NULL) reports the largest
// signature of the curve, as ECDSA_size does; a short buffer is an error.
func ecdsaSignInto(key *ecKey, md cryptoc.Hash, nonce uint64, digest []byte, sig *C.uchar, siglen *C.size_t, sigsize C.size_t) C.int {
	if sig == nil {
		*siglen = C.size_t(key.cv().maxSig)
		return 1
	}
	der, err := ecdsaSign(key, md, nonce, digest)
	if err != nil || uint64(sigsize) < uint64(len(der)) {
		return 0
	}
	copy(unsafe.Slice((*byte)(unsafe.Pointer(sig)), len(der)), der)
	*siglen = C.size_t(len(der))
	recordOp("ecdsa")
	return 1
}
