package main

// rsa_oaep.go: RSA-OAEP encryption and decryption (OSSL_OP_ASYM_CIPHER), the
// module's KTS-IFC (SP 800-56B, KTS-OAEP-basic). Served with what CAVP
// tested: moduli of 2048, 3072 and 4096 bits, e = 65537, SHA-2 and SHA-3
// hashes. The digest must be set: OpenSSL's default is SHA-1. PKCS#1 v1.5,
// which TLS 1.2 RSA key exchange uses, and unpadded RSA are refused.

// #define OSSL_provider_init SUPPRESSED_OSSL_provider_init
// #include <openssl/core_dispatch.h>
// #undef OSSL_provider_init
// #include <openssl/core_names.h>
// #include <openssl/params.h>
// #include <stdlib.h>
//
// extern const OSSL_PARAM gofips_rsa_oaep_settable_tbl[7];
// extern const OSSL_PARAM gofips_rsa_oaep_gettable_tbl[5];
import "C"

import (
	cryptoc "crypto"
	cryptorand "crypto/rand"
	"crypto/rsa"
	"strings"
	"sync"
	"unsafe"
)

const padOAEP = 4 // RSA_PKCS1_OAEP_PADDING

// oaepHashes are the hashes CAVP lists for KTS-IFC, each with OpenSSL's names
// for it, the provider name first.
var oaepHashes = []struct {
	md    cryptoc.Hash
	names []string
}{
	{cryptoc.SHA224, []string{"SHA2-224", "SHA-224", "SHA224", "2.16.840.1.101.3.4.2.4"}},
	{cryptoc.SHA256, []string{"SHA2-256", "SHA-256", "SHA256", "2.16.840.1.101.3.4.2.1"}},
	{cryptoc.SHA384, []string{"SHA2-384", "SHA-384", "SHA384", "2.16.840.1.101.3.4.2.2"}},
	{cryptoc.SHA512, []string{"SHA2-512", "SHA-512", "SHA512", "2.16.840.1.101.3.4.2.3"}},
	{cryptoc.SHA512_224, []string{"SHA2-512/224", "SHA-512/224", "SHA512-224", "2.16.840.1.101.3.4.2.5"}},
	{cryptoc.SHA512_256, []string{"SHA2-512/256", "SHA-512/256", "SHA512-256", "2.16.840.1.101.3.4.2.6"}},
	{cryptoc.SHA3_224, []string{"SHA3-224", "2.16.840.1.101.3.4.2.7"}},
	{cryptoc.SHA3_256, []string{"SHA3-256", "2.16.840.1.101.3.4.2.8"}},
	{cryptoc.SHA3_384, []string{"SHA3-384", "2.16.840.1.101.3.4.2.9"}},
	{cryptoc.SHA3_512, []string{"SHA3-512", "2.16.840.1.101.3.4.2.10"}},
}

func oaepHash(name string) cryptoc.Hash {
	for _, h := range oaepHashes {
		for _, n := range h.names {
			if strings.EqualFold(n, name) {
				return h.md
			}
		}
	}
	return 0
}

func oaepHashName(md cryptoc.Hash) string {
	for _, h := range oaepHashes {
		if h.md == md {
			return h.names[0]
		}
	}
	return "" // none set, as the default provider reports it
}

type oaepSettings struct {
	pad   int
	md    cryptoc.Hash // 0: not set, and the operation is refused
	mgf1  cryptoc.Hash // 0: same as md
	label []byte
}

type rsaOAEPCtx struct {
	mu      sync.Mutex
	key     *rsaKey
	decrypt bool
	oaepSettings
	labelC unsafe.Pointer // the copy get_ctx_params hands out
}

func regGetOAEP(id uint64) *rsaOAEPCtx {
	c, _ := regGet(id).(*rsaOAEPCtx)
	return c
}

func (c *rsaOAEPCtx) freeLabelC() {
	C.free(c.labelC)
	c.labelC = nil
}

//export gofips_rsa_oaep_newctx
func gofips_rsa_oaep_newctx(provctx *C.void) C.uint64_t {
	return handleGuard(func() C.uint64_t {
		_ = provctx
		return C.uint64_t(regPut(&rsaOAEPCtx{}))
	})
}

//export gofips_rsa_oaep_freectx
func gofips_rsa_oaep_freectx(ctx C.uint64_t) {
	if c := regGetOAEP(uint64(ctx)); c != nil {
		withLock(&c.mu, c.freeLabelC)
	}
	regDel(uint64(ctx))
}

//export gofips_rsa_oaep_dupctx
func gofips_rsa_oaep_dupctx(ctx C.uint64_t) C.uint64_t {
	return handleGuard(func() C.uint64_t {
		c := regGetOAEP(uint64(ctx))
		if c == nil {
			return 0
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		return C.uint64_t(regPut(&rsaOAEPCtx{key: c.key, decrypt: c.decrypt, oaepSettings: c.oaepSettings}))
	})
}

// oaepKey reports whether CAVP tested KTS-IFC with the key's parameters.
func oaepKey(k *rsaKey) bool {
	return k.n != nil && !k.pss && testedSize(k.n.BitLen()) && k.e == rsaExponent
}

func oaepInit(ctx, provkey C.uint64_t, params *C.OSSL_PARAM, decrypt bool) C.int {
	c, k := regGetOAEP(uint64(ctx)), regGetRsaKey(uint64(provkey))
	if c == nil || k == nil || !oaepKey(k) || (decrypt && k.priv == nil) {
		return 0
	}
	// PKCS#1 v1.5 is the default provider's padding too.
	s := oaepSettings{pad: padPKCS1}
	if !s.set(params) {
		return 0
	}
	withLock(&c.mu, func() {
		c.freeLabelC()
		c.key, c.decrypt, c.oaepSettings = k, decrypt, s
	})
	return 1
}

//export gofips_rsa_oaep_encrypt_init
func gofips_rsa_oaep_encrypt_init(ctx, provkey C.uint64_t, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int { return oaepInit(ctx, provkey, params, false) })
}

//export gofips_rsa_oaep_decrypt_init
func gofips_rsa_oaep_decrypt_init(ctx, provkey C.uint64_t, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int { return oaepInit(ctx, provkey, params, true) })
}

func oaepEncrypt(k *rsaKey, s *oaepSettings, msg []byte) ([]byte, error) {
	return rsa.EncryptOAEPWithOptions(cryptorand.Reader, k.pub(), msg, &rsa.OAEPOptions{Hash: s.md, MGFHash: s.mgf1, Label: s.label})
}

func oaepDecrypt(k *rsaKey, s *oaepSettings, ct []byte) ([]byte, error) {
	return k.priv.Decrypt(nil, ct, &rsa.OAEPOptions{Hash: s.md, MGFHash: s.mgf1, Label: s.label})
}

// oaepCrypt runs either direction. out must hold a full modulus, as in the
// default provider, so that a short buffer says nothing about the plaintext;
// every decryption failure looks the same to the caller.
func oaepCrypt(ctx C.uint64_t, out *C.uchar, outlen *C.size_t, outsize C.size_t, in *C.uchar, inlen C.size_t, decrypt bool) C.int {
	c := regGetOAEP(uint64(ctx))
	if c == nil || outlen == nil {
		return 0
	}
	c.mu.Lock()
	k, dir, s := c.key, c.decrypt, c.oaepSettings
	c.mu.Unlock()
	if k == nil || dir != decrypt || s.pad != padOAEP || s.md == 0 || (decrypt && k.priv == nil) {
		return 0
	}
	size := k.pub().Size()
	if out == nil {
		*outlen = C.size_t(size)
		return 1
	}
	if outsize < C.size_t(size) || (in == nil && inlen > 0) {
		return 0
	}
	data := unsafe.Slice((*byte)(unsafe.Pointer(in)), int(inlen))
	op := oaepEncrypt
	if decrypt {
		op = oaepDecrypt
	}
	res, err := op(k, &s, data)
	if err != nil {
		return 0
	}
	defer clear(res)
	copy(unsafe.Slice((*byte)(unsafe.Pointer(out)), size), res)
	*outlen = C.size_t(len(res))
	recordOp("rsa")
	return 1
}

//export gofips_rsa_oaep_encrypt
func gofips_rsa_oaep_encrypt(ctx C.uint64_t, out *C.uchar, outlen *C.size_t, outsize C.size_t, in *C.uchar, inlen C.size_t) C.int {
	return opGuard(func() C.int { return oaepCrypt(ctx, out, outlen, outsize, in, inlen, false) })
}

//export gofips_rsa_oaep_decrypt
func gofips_rsa_oaep_decrypt(ctx C.uint64_t, out *C.uchar, outlen *C.size_t, outsize C.size_t, in *C.uchar, inlen C.size_t) C.int {
	return opGuard(func() C.int { return oaepCrypt(ctx, out, outlen, outsize, in, inlen, true) })
}

// set applies params, or changes nothing and returns false.
func (s *oaepSettings) set(params *C.OSSL_PARAM) bool {
	if params == nil {
		return true
	}
	n := *s
	for i := 0; i < paramCount(params); i++ {
		p := paramAt(params, i)
		if p.key == nil {
			break
		}
		var str string
		var num uint64
		switch C.GoString(p.key) {
		case C.OSSL_ASYM_CIPHER_PARAM_PAD_MODE:
			if getUtf8Param(p, &str) {
				if str != "oaep" {
					return false
				}
			} else if !getUintParam(p, &num) || num != padOAEP {
				return false
			}
			n.pad = padOAEP
		case C.OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST:
			if !getUtf8Param(p, &str) {
				return false
			}
			if n.md = oaepHash(str); n.md == 0 {
				return false
			}
		case C.OSSL_ASYM_CIPHER_PARAM_MGF1_DIGEST:
			if !getUtf8Param(p, &str) {
				return false
			}
			if n.mgf1 = oaepHash(str); n.mgf1 == 0 {
				return false
			}
		case C.OSSL_ASYM_CIPHER_PARAM_OAEP_LABEL:
			if p.data_type != C.OSSL_PARAM_OCTET_STRING {
				return false
			}
			n.label = append([]byte(nil), getOctetParam(p)...)
		case C.OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST_PROPS, C.OSSL_ASYM_CIPHER_PARAM_MGF1_DIGEST_PROPS:
		default:
			return false
		}
	}
	*s = n
	return true
}

//export gofips_rsa_oaep_set_ctx_params
func gofips_rsa_oaep_set_ctx_params(ctx C.uint64_t, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int {
		c := regGetOAEP(uint64(ctx))
		if c == nil {
			return 0
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if !c.oaepSettings.set(params) {
			return 0
		}
		c.freeLabelC()
		return 1
	})
}

//export gofips_rsa_oaep_get_ctx_params
func gofips_rsa_oaep_get_ctx_params(ctx C.uint64_t, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int {
		c := regGetOAEP(uint64(ctx))
		if c == nil {
			return 0
		}
		if params == nil {
			return 1
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		for i := 0; i < paramCount(params); i++ {
			p := paramAt(params, i)
			if p.key == nil {
				break
			}
			ok := true
			switch C.GoString(p.key) {
			case C.OSSL_ASYM_CIPHER_PARAM_PAD_MODE:
				if p.data_type == C.OSSL_PARAM_UTF8_STRING {
					ok = setUtf8Ptr(p, map[int]string{padPKCS1: "pkcs1", padOAEP: "oaep"}[c.pad])
				} else {
					ok = setIntParam(p, c.pad)
				}
			case C.OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST:
				ok = setUtf8Ptr(p, oaepHashName(c.md))
			case C.OSSL_ASYM_CIPHER_PARAM_MGF1_DIGEST:
				md := c.mgf1
				if md == 0 {
					md = c.md
				}
				ok = setUtf8Ptr(p, oaepHashName(md))
			case C.OSSL_ASYM_CIPHER_PARAM_OAEP_LABEL:
				ok = c.getLabel(p)
			}
			if !ok {
				return 0
			}
		}
		return 1
	})
}

// getLabel hands out a pointer to the label, which EVP_PKEY_CTX_get0_rsa_oaep_label
// reads; it stays valid until the ctx changes or is freed.
func (c *rsaOAEPCtx) getLabel(p *C.OSSL_PARAM) bool {
	if p.data_type != C.OSSL_PARAM_OCTET_PTR {
		return false
	}
	p.return_size = C.size_t(len(c.label))
	if p.data == nil {
		return true
	}
	if c.labelC == nil && len(c.label) > 0 {
		c.labelC = C.CBytes(c.label)
	}
	*(*unsafe.Pointer)(p.data) = c.labelC
	return true
}

//export gofips_rsa_oaep_settable_ctx_params
func gofips_rsa_oaep_settable_ctx_params(ctx C.uint64_t, provctx *C.void) *C.OSSL_PARAM {
	_ = ctx
	_ = provctx
	return &C.gofips_rsa_oaep_settable_tbl[0]
}

//export gofips_rsa_oaep_gettable_ctx_params
func gofips_rsa_oaep_gettable_ctx_params(ctx C.uint64_t, provctx *C.void) *C.OSSL_PARAM {
	_ = ctx
	_ = provctx
	return &C.gofips_rsa_oaep_gettable_tbl[0]
}
