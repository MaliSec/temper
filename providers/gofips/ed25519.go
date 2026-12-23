package main

// ed25519.go: Ed25519 keys and signatures (FIPS 186-5), pure and pre-hashed
// (Ed25519ph, with an optional context), as SP 5247 Table 6 lists them.
// Ed25519ctx is refused: the module reports it as non-approved.

// #include <stdlib.h>
// #define OSSL_provider_init SUPPRESSED_OSSL_provider_init
// #include <openssl/core_dispatch.h>
// #undef OSSL_provider_init
// #include <openssl/core_names.h>
// #include "dispatch_abi_compat.h"
//
// extern const OSSL_PARAM gofips_ed25519_key_types[3];
// extern const OSSL_PARAM gofips_ed25519_keymgmt_params[7];
// extern const OSSL_PARAM gofips_ed25519_sig_settable_tbl[3];
// extern const OSSL_PARAM gofips_ed25519_sig_gettable_tbl[2];
// extern int gofips_call_key_cb(OSSL_CALLBACK *cb, void *cbarg, const unsigned char *seed, size_t seedlen,
//                               const unsigned char *pub, size_t publen, const unsigned char *priv, size_t privlen);
import "C"

import (
	cryptoc "crypto"
	"crypto/ed25519"
	cryptorand "crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"strings"
	"sync"
	"unsafe"
)

// edKey is empty until imported or generated, then does not change until free.
type edKey struct {
	mu   sync.Mutex
	priv ed25519.PrivateKey // nil for a public key
	pub  ed25519.PublicKey
}

func (k *edKey) get() (ed25519.PrivateKey, ed25519.PublicKey) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.priv, k.pub
}

func regGetEdKey(id uint64) *edKey {
	k, _ := regGet(id).(*edKey)
	return k
}

func bytesPtr(b []byte) (*C.uchar, C.size_t) {
	if len(b) == 0 {
		return nil, 0
	}
	return (*C.uchar)(unsafe.Pointer(&b[0])), C.size_t(len(b))
}

// input is the caller's buffer; ok is false for a length with no data.
func input(p *C.uchar, n C.size_t) (b []byte, ok bool) {
	if n == 0 {
		return nil, true
	}
	if p == nil {
		return nil, false
	}
	return unsafe.Slice((*byte)(unsafe.Pointer(p)), int(n)), true
}

//export gofips_ed25519_keymgmt_new
func gofips_ed25519_keymgmt_new(provctx *C.void) C.uint64_t {
	return handleGuard(func() C.uint64_t {
		_ = provctx
		return C.uint64_t(regPut(&edKey{}))
	})
}

//export gofips_ed25519_keymgmt_free
func gofips_ed25519_keymgmt_free(keydata C.uint64_t) {
	if k := regGetEdKey(uint64(keydata)); k != nil {
		withLock(&k.mu, func() { clear(k.priv); k.priv, k.pub = nil, nil })
	}
	regDel(uint64(keydata))
}

//export gofips_ed25519_keymgmt_has
func gofips_ed25519_keymgmt_has(keydata C.uint64_t, selection C.int) C.int {
	return opGuard(func() C.int {
		k := regGetEdKey(uint64(keydata))
		if k == nil {
			return 0
		}
		priv, pub := k.get()
		if (selection&selPrivate != 0 && priv == nil) || (selection&selPublic != 0 && pub == nil) {
			return 0
		}
		return 1
	})
}

// The public key of an imported private key is derived from it; one given with
// it must match.
//
//export gofips_ed25519_keymgmt_import
func gofips_ed25519_keymgmt_import(keydata C.uint64_t, selection C.int, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int {
		k := regGetEdKey(uint64(keydata))
		if k == nil || params == nil || selection&(selPrivate|selPublic) == 0 {
			return 0
		}
		var seed, pub []byte
		for i := 0; i < paramCount(params); i++ {
			p := paramAt(params, i)
			var dst *[]byte
			switch C.GoString(p.key) {
			case C.OSSL_PKEY_PARAM_PRIV_KEY:
				if selection&selPrivate == 0 {
					continue
				}
				dst = &seed
			case C.OSSL_PKEY_PARAM_PUB_KEY:
				dst = &pub
			default:
				continue
			}
			if p.data_type != C.OSSL_PARAM_OCTET_STRING || p.data_size != 32 {
				return 0
			}
			*dst = getOctetParam(p)
		}
		var priv ed25519.PrivateKey
		switch {
		case seed != nil:
			priv = ed25519.NewKeyFromSeed(seed)
			if derived := priv.Public().(ed25519.PublicKey); pub != nil && !derived.Equal(ed25519.PublicKey(pub)) {
				clear(priv)
				return 0
			}
			pub = priv[ed25519.SeedSize:]
		case pub == nil:
			return 0
		}
		k.mu.Lock()
		defer k.mu.Unlock()
		if k.pub != nil {
			clear(priv)
			return 0
		}
		k.priv, k.pub = priv, append([]byte(nil), pub...)
		return 1
	})
}

//export gofips_ed25519_keymgmt_export
func gofips_ed25519_keymgmt_export(keydata C.uint64_t, selection C.int, cb *C.OSSL_CALLBACK, cbarg *C.void) C.int {
	return opGuard(func() C.int {
		k := regGetEdKey(uint64(keydata))
		if k == nil || cb == nil || selection&(selPrivate|selPublic) == 0 {
			return 0
		}
		priv, pub := k.get()
		if pub == nil {
			return 0
		}
		var seed []byte
		if selection&selPrivate != 0 && priv != nil {
			seed = priv.Seed()
			defer clear(seed)
		}
		pubPtr, pubLen := bytesPtr(pub)
		seedPtr, seedLen := bytesPtr(seed)
		return C.gofips_call_key_cb(cb, unsafe.Pointer(cbarg), nil, 0, pubPtr, pubLen, seedPtr, seedLen)
	})
}

//export gofips_ed25519_keymgmt_key_types
func gofips_ed25519_keymgmt_key_types(selection C.int) *C.OSSL_PARAM {
	if selection&(selPrivate|selPublic) == 0 {
		return nil
	}
	return &C.gofips_ed25519_key_types[0]
}

//export gofips_ed25519_keymgmt_get_params
func gofips_ed25519_keymgmt_get_params(keydata C.uint64_t, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int {
		k := regGetEdKey(uint64(keydata))
		if k == nil {
			return 0
		}
		if params == nil {
			return 1
		}
		priv, pub := k.get()
		for i := 0; i < paramCount(params); i++ {
			p, ok := paramAt(params, i), true
			switch C.GoString(p.key) {
			case C.OSSL_PKEY_PARAM_BITS:
				ok = setUint32(p, 256)
			case C.OSSL_PKEY_PARAM_SECURITY_BITS:
				ok = setUint32(p, 128)
			case C.OSSL_PKEY_PARAM_MAX_SIZE:
				ok = setUint32(p, ed25519.SignatureSize)
			case C.OSSL_PKEY_PARAM_MANDATORY_DIGEST:
				ok = setUtf8Ptr(p, "") // the signature takes no digest
			case C.OSSL_PKEY_PARAM_PUB_KEY:
				if pub != nil {
					ok = setOctetString(p, pub)
				}
			case C.OSSL_PKEY_PARAM_PRIV_KEY:
				if priv != nil {
					seed := priv.Seed()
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

//export gofips_ed25519_keymgmt_gettable_params
func gofips_ed25519_keymgmt_gettable_params(provctx *C.void) *C.OSSL_PARAM {
	_ = provctx
	return &C.gofips_ed25519_keymgmt_params[0]
}

//export gofips_ed25519_keymgmt_match
func gofips_ed25519_keymgmt_match(a, b C.uint64_t, selection C.int) C.int {
	return opGuard(func() C.int {
		k1, k2 := regGetEdKey(uint64(a)), regGetEdKey(uint64(b))
		if k1 == nil || k2 == nil {
			return 0
		}
		if selection&(selPrivate|selPublic) == 0 {
			return 1 // no domain parameters to differ
		}
		_, p1 := k1.get()
		_, p2 := k2.get()
		if p1 == nil || p2 == nil {
			return 0
		}
		return C.int(subtle.ConstantTimeCompare(p1, p2))
	})
}

// edValidPublic is the module's public-key check: the point is on the curve.
// crypto/ed25519 makes it before it looks at the (invalid) signature.
func edValidPublic(pub ed25519.PublicKey) bool {
	err := ed25519.VerifyWithOptions(pub, nil, make([]byte, ed25519.SignatureSize), &ed25519.Options{})
	return err == nil || !strings.Contains(err.Error(), "public key")
}

//export gofips_ed25519_keymgmt_validate
func gofips_ed25519_keymgmt_validate(keydata C.uint64_t, selection C.int, checkType C.int) C.int {
	return opGuard(func() C.int {
		_ = checkType
		k := regGetEdKey(uint64(keydata))
		if k == nil {
			return 0
		}
		priv, pub := k.get()
		if selection&selPublic != 0 && (pub == nil || !edValidPublic(pub)) {
			return 0
		}
		if selection&selPrivate != 0 && priv == nil {
			return 0
		}
		return 1 // import and generation derive the public key
	})
}

//export gofips_ed25519_keymgmt_dup
func gofips_ed25519_keymgmt_dup(keydata C.uint64_t, selection C.int) C.uint64_t {
	return handleGuard(func() C.uint64_t {
		k := regGetEdKey(uint64(keydata))
		if k == nil {
			return 0
		}
		// The whole key, whatever the selection, as the EC keys.
		_ = selection
		priv, pub := k.get()
		return C.uint64_t(regPut(&edKey{priv: append(ed25519.PrivateKey(nil), priv...), pub: append(ed25519.PublicKey(nil), pub...)}))
	})
}

type edGen struct{ params bool } // params: no key was asked for

//export gofips_ed25519_keymgmt_gen_init
func gofips_ed25519_keymgmt_gen_init(provctx *C.void, selection C.int, params *C.OSSL_PARAM) C.uint64_t {
	return handleGuard(func() C.uint64_t {
		_, _ = provctx, params
		return C.uint64_t(regPut(&edGen{params: selection&(selPrivate|selPublic) == 0}))
	})
}

//export gofips_ed25519_keymgmt_gen
func gofips_ed25519_keymgmt_gen(genctx C.uint64_t, cb *C.OSSL_CALLBACK, cbarg *C.void) C.uint64_t {
	return handleGuard(func() C.uint64_t {
		_, _ = cb, cbarg
		g, _ := regGet(uint64(genctx)).(*edGen)
		if g == nil {
			return 0
		}
		if g.params {
			return C.uint64_t(regPut(&edKey{}))
		}
		pub, priv, err := ed25519.GenerateKey(cryptorand.Reader)
		if err != nil {
			return 0
		}
		return C.uint64_t(regPut(&edKey{priv: priv, pub: pub}))
	})
}

//export gofips_ed25519_keymgmt_gen_cleanup
func gofips_ed25519_keymgmt_gen_cleanup(genctx C.uint64_t) {
	regDel(uint64(genctx))
}

// ---- signature ----

// edState is one operation: Ed25519ph if ph, else pure Ed25519.
type edState struct {
	key       *edKey
	ph        bool
	context   string
	preset    bool // the algorithm fetched fixes the instance
	prehashed bool // the caller passes the SHA-512 digest, not the message
}

type edSigCtx struct {
	mu sync.Mutex
	st edState
}

func regGetEdSig(id uint64) *edSigCtx {
	s, _ := regGet(id).(*edSigCtx)
	return s
}

func (s *edSigCtx) state() edState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.st
}

//export gofips_ed25519_sig_newctx
func gofips_ed25519_sig_newctx(provctx *C.void, propq *C.char) C.uint64_t {
	return handleGuard(func() C.uint64_t {
		_, _ = provctx, propq
		return C.uint64_t(regPut(&edSigCtx{}))
	})
}

//export gofips_ed25519_sig_freectx
func gofips_ed25519_sig_freectx(sctx C.uint64_t) {
	regDel(uint64(sctx))
}

//export gofips_ed25519_sig_dupctx
func gofips_ed25519_sig_dupctx(sctx C.uint64_t) C.uint64_t {
	return handleGuard(func() C.uint64_t {
		s := regGetEdSig(uint64(sctx))
		if s == nil {
			return 0
		}
		return C.uint64_t(regPut(&edSigCtx{st: s.state()}))
	})
}

// apply returns the state with the instance and context of params.
func (st edState) apply(params *C.OSSL_PARAM) (edState, bool) {
	if params == nil {
		return st, true
	}
	for i := 0; i < paramCount(params); i++ {
		p := paramAt(params, i)
		switch C.GoString(p.key) {
		case C.OSSL_SIGNATURE_PARAM_INSTANCE:
			var name string
			if st.preset || !getUtf8Param(p, &name) {
				return st, false
			}
			switch strings.ToLower(name) {
			case "ed25519":
				st.ph = false
			case "ed25519ph":
				st.ph = true
			default:
				return st, false
			}
		case C.OSSL_SIGNATURE_PARAM_CONTEXT_STRING:
			if p.data_type != C.OSSL_PARAM_OCTET_STRING || p.data_size > 255 {
				return st, false
			}
			st.context = string(getOctetParam(p))
		case C.OSSL_SIGNATURE_PARAM_TLS_VERSION:
		default:
			return st, false
		}
	}
	return st, true
}

// edInit starts an operation; a refusal leaves the context as it was.
func edInit(sctx, provkey C.uint64_t, st edState, params *C.OSSL_PARAM) C.int {
	s, k := regGetEdSig(uint64(sctx)), regGetEdKey(uint64(provkey))
	if s == nil || k == nil {
		return 0
	}
	if _, pub := k.get(); pub == nil {
		return 0
	}
	st.key = k
	st, ok := st.apply(params)
	if !ok {
		return 0
	}
	withLock(&s.mu, func() { s.st = st })
	return 1
}

// gofips_ed25519_sig_digest_init serves EVP_DigestSignInit and
// EVP_DigestVerifyInit; without a key it keeps the current operation.
//
//export gofips_ed25519_sig_digest_init
func gofips_ed25519_sig_digest_init(sctx C.uint64_t, mdname *C.char, provkey C.uint64_t, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int {
		if mdname != nil && *mdname != 0 {
			return 0
		}
		if s := regGetEdSig(uint64(sctx)); provkey == 0 && s != nil && s.state().key != nil {
			return edSetParams(s, params)
		}
		return edInit(sctx, provkey, edState{}, params)
	})
}

// gofips_ed25519_sig_prehash_init serves EVP_PKEY_sign_init and
// EVP_PKEY_verify_init, which pass a digest: only Ed25519ph takes one.
//
//export gofips_ed25519_sig_prehash_init
func gofips_ed25519_sig_prehash_init(sctx C.uint64_t, provkey C.uint64_t, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int { return edInit(sctx, provkey, edState{prehashed: true}, params) })
}

//export gofips_ed25519_sig_message_init
func gofips_ed25519_sig_message_init(sctx C.uint64_t, provkey C.uint64_t, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int { return edInit(sctx, provkey, edState{preset: true}, params) })
}

//export gofips_ed25519_sig_ph_prehash_init
func gofips_ed25519_sig_ph_prehash_init(sctx C.uint64_t, provkey C.uint64_t, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int {
		return edInit(sctx, provkey, edState{ph: true, preset: true, prehashed: true}, params)
	})
}

//export gofips_ed25519_sig_ph_message_init
func gofips_ed25519_sig_ph_message_init(sctx C.uint64_t, provkey C.uint64_t, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int { return edInit(sctx, provkey, edState{ph: true, preset: true}, params) })
}

// message returns what the module signs and its options, or nil options if
// the state does not allow the operation.
func (st edState) message(tbs *C.uchar, tbslen C.size_t) ([]byte, *ed25519.Options) {
	m, ok := input(tbs, tbslen)
	switch {
	case !ok || st.key == nil:
		return nil, nil
	case !st.ph && (st.prehashed || st.context != ""):
		return nil, nil // a digest needs Ed25519ph; a context would be Ed25519ctx
	case !st.ph:
		return m, &ed25519.Options{}
	case st.prehashed && len(m) != sha512.Size:
		return nil, nil
	case !st.prehashed:
		d := sha512.Sum512(m)
		m = d[:]
	}
	return m, &ed25519.Options{Hash: cryptoc.SHA512, Context: st.context}
}

//export gofips_ed25519_sig_sign
func gofips_ed25519_sig_sign(sctx C.uint64_t, sig *C.uchar, siglen *C.size_t, sigsize C.size_t, tbs *C.uchar, tbslen C.size_t) C.int {
	return opGuard(func() C.int {
		s := regGetEdSig(uint64(sctx))
		if s == nil || siglen == nil {
			return 0
		}
		st := s.state()
		if st.key == nil {
			return 0
		}
		if sig == nil {
			*siglen = ed25519.SignatureSize
			return 1
		}
		m, opts := st.message(tbs, tbslen)
		priv, _ := st.key.get()
		if opts == nil || priv == nil || sigsize < ed25519.SignatureSize {
			return 0
		}
		out, err := priv.Sign(nil, m, opts)
		if err != nil {
			return 0
		}
		copy(unsafe.Slice((*byte)(unsafe.Pointer(sig)), len(out)), out)
		*siglen = C.size_t(len(out))
		recordOp("eddsa")
		return 1
	})
}

//export gofips_ed25519_sig_verify
func gofips_ed25519_sig_verify(sctx C.uint64_t, sig *C.uchar, siglen C.size_t, tbs *C.uchar, tbslen C.size_t) C.int {
	return opGuard(func() C.int {
		s := regGetEdSig(uint64(sctx))
		if s == nil || sig == nil || siglen != ed25519.SignatureSize {
			return 0
		}
		st := s.state()
		m, opts := st.message(tbs, tbslen)
		if opts == nil {
			return 0
		}
		_, pub := st.key.get()
		sb, _ := input(sig, siglen)
		if pub == nil || ed25519.VerifyWithOptions(pub, m, sb, opts) != nil {
			return 0
		}
		recordOp("eddsa")
		return 1
	})
}

func edSetParams(s *edSigCtx, params *C.OSSL_PARAM) C.int {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.st.apply(params)
	if !ok {
		return 0
	}
	s.st = st
	return 1
}

//export gofips_ed25519_sig_set_ctx_params
func gofips_ed25519_sig_set_ctx_params(sctx C.uint64_t, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int {
		s := regGetEdSig(uint64(sctx))
		if s == nil {
			return 0
		}
		return edSetParams(s, params)
	})
}

//export gofips_ed25519_sig_get_ctx_params
func gofips_ed25519_sig_get_ctx_params(sctx C.uint64_t, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int {
		s := regGetEdSig(uint64(sctx))
		if s == nil {
			return 0
		}
		if params == nil {
			return 1
		}
		st := s.state()
		for i := 0; i < paramCount(params); i++ {
			p := paramAt(params, i)
			// The identifier names pure Ed25519 only.
			if C.GoString(p.key) == C.OSSL_SIGNATURE_PARAM_ALGORITHM_ID &&
				(st.key == nil || st.ph || !setOctetString(p, ed25519AlgorithmID)) {
				return 0
			}
		}
		return 1
	})
}

//export gofips_ed25519_sig_settable_ctx_params
func gofips_ed25519_sig_settable_ctx_params(sctx C.uint64_t, provctx *C.void) *C.OSSL_PARAM {
	_, _ = sctx, provctx
	return &C.gofips_ed25519_sig_settable_tbl[0]
}

//export gofips_ed25519_sig_gettable_ctx_params
func gofips_ed25519_sig_gettable_ctx_params(sctx C.uint64_t, provctx *C.void) *C.OSSL_PARAM {
	_, _ = sctx, provctx
	return &C.gofips_ed25519_sig_gettable_tbl[0]
}
