package main

// cSHAKE-128 and cSHAKE-256 (SP 800-185) through crypto/sha3, under the
// digest names and parameters OpenSSL 4.0 gives them. As there: the output
// length defaults to 32 or 64 bytes, the function name is empty or one NIST
// defined, and the customization string is under 512 bytes. Output is 2 to
// 8192 bytes, the lengths CAVP tested (SP 5247 Table 6).

// #define OSSL_provider_init SUPPRESSED_OSSL_provider_init
// #include <openssl/core_dispatch.h>
// #undef OSSL_provider_init
// #include <openssl/core_names.h>
// #include <openssl/params.h>
//
// extern const OSSL_PARAM gofips_cshake_settable_ctx_params_tbl[6];
// extern const OSSL_PARAM gofips_cshake_gettable_ctx_params_tbl[3];
import "C"

import (
	"crypto/sha3"
	"strings"
	"sync"
	"unsafe"
)

const (
	cshakeMinOutput = 2
	cshakeMaxOutput = 8192
	cshakeMaxCustom = 511
)

type cshakeCtx struct {
	mu      sync.Mutex
	variant int // 128 or 256
	n, s    string
	xoflen  int
	x       *sha3.SHAKE // built at the first update or at final
	done    bool
}

func regGetCshake(id uint64) *cshakeCtx {
	c, _ := regGet(id).(*cshakeCtx)
	return c
}

func (c *cshakeCtx) reset() {
	c.n, c.s, c.x, c.done = "", "", nil, false
	c.xoflen = c.variant / 4
}

func (c *cshakeCtx) shake() *sha3.SHAKE {
	if c.x == nil {
		if c.variant == 128 {
			c.x = sha3.NewCSHAKE128([]byte(c.n), []byte(c.s))
		} else {
			c.x = sha3.NewCSHAKE256([]byte(c.n), []byte(c.s))
		}
	}
	return c.x
}

// set applies params, or changes nothing. A refused output length also ends
// the context: EVP_DigestFinalXOF calls final even when setting it fails,
// which would return fewer bytes than the caller asked for.
func (c *cshakeCtx) set(params *C.OSSL_PARAM) bool {
	if params == nil {
		return true
	}
	n, s, xoflen := c.n, c.s, c.xoflen
	for i := 0; i < paramCount(params); i++ {
		p := paramAt(params, i)
		if p.key == nil {
			break
		}
		switch C.GoString(p.key) {
		case C.OSSL_DIGEST_PARAM_XOFLEN, C.OSSL_DIGEST_PARAM_SIZE:
			var v uint64
			if !getUintParam(p, &v) || v < cshakeMinOutput || v > cshakeMaxOutput {
				c.done = true
				return false
			}
			xoflen = int(v)
		case "function-name": // OSSL_DIGEST_PARAM_FUNCTION_NAME (OpenSSL 4.0 headers)
			var v string
			if c.x != nil || !getUtf8Param(p, &v) {
				return false
			}
			n = ""
			for _, f := range []string{"KMAC", "TupleHash", "ParallelHash"} {
				// OpenSSL ignores case except in the first letter.
				if strings.HasPrefix(v, f[:1]) && strings.EqualFold(v, f) {
					n = f
				}
			}
			if v != "" && n == "" {
				return false
			}
		case "customization": // OSSL_DIGEST_PARAM_CUSTOMIZATION (OpenSSL 4.0 headers)
			if c.x != nil || !getUtf8Param(p, &s) || len(s) > cshakeMaxCustom {
				return false
			}
		case "properties":
		default:
			return false
		}
	}
	c.n, c.s, c.xoflen = n, s, xoflen
	return true
}

//export gofips_cshake_newctx
func gofips_cshake_newctx(variant C.int) C.uint64_t {
	return handleGuard(func() C.uint64_t {
		c := &cshakeCtx{variant: int(variant)}
		c.reset()
		return C.uint64_t(regPut(c))
	})
}

//export gofips_cshake_init
func gofips_cshake_init(dctx C.uint64_t, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int {
		c := regGetCshake(uint64(dctx))
		if c == nil {
			return 0
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		c.reset()
		if !c.set(params) {
			c.done = true
			return 0
		}
		return 1
	})
}

//export gofips_cshake_update
func gofips_cshake_update(dctx C.uint64_t, in *C.uchar, inl C.size_t) C.int {
	return opGuard(func() C.int {
		c := regGetCshake(uint64(dctx))
		if c == nil || (in == nil && inl > 0) {
			return 0
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.done {
			return 0
		}
		_, _ = c.shake().Write(unsafe.Slice((*byte)(unsafe.Pointer(in)), int(inl)))
		return 1
	})
}

//export gofips_cshake_final
func gofips_cshake_final(dctx C.uint64_t, out *C.uchar, outl *C.size_t, outsz C.size_t) C.int {
	return opGuard(func() C.int {
		c := regGetCshake(uint64(dctx))
		if c == nil || out == nil || outl == nil {
			return 0
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.done || uint64(outsz) < uint64(c.xoflen) {
			return 0
		}
		_, _ = c.shake().Read(unsafe.Slice((*byte)(unsafe.Pointer(out)), c.xoflen))
		*outl = C.size_t(c.xoflen)
		c.done = true
		recordOp("digest")
		return 1
	})
}

//export gofips_cshake_dupctx
func gofips_cshake_dupctx(src C.uint64_t) C.uint64_t {
	return handleGuard(func() C.uint64_t {
		s := regGetCshake(uint64(src))
		if s == nil {
			return 0
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		n := &cshakeCtx{variant: s.variant, n: s.n, s: s.s, xoflen: s.xoflen, done: s.done}
		if s.x != nil {
			state, err := s.x.MarshalBinary()
			if err != nil || n.shake().UnmarshalBinary(state) != nil {
				return 0
			}
		}
		return C.uint64_t(regPut(n))
	})
}

//export gofips_cshake_freectx
func gofips_cshake_freectx(dctx C.uint64_t) {
	if c := regGetCshake(uint64(dctx)); c != nil {
		withLock(&c.mu, func() { c.reset(); c.done = true })
	}
	regDel(uint64(dctx))
}

//export gofips_cshake_get_params
func gofips_cshake_get_params(variant C.int, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int {
		if params == nil {
			return 0
		}
		_, block := sha3Sizes(int(variant), true)
		for i := 0; i < paramCount(params); i++ {
			p := paramAt(params, i)
			if p.key == nil {
				break
			}
			ok := true
			switch C.GoString(p.key) {
			case C.OSSL_DIGEST_PARAM_SIZE:
				ok = setUint(p, uint64(variant)/4)
			case C.OSSL_DIGEST_PARAM_BLOCK_SIZE:
				ok = setUint(p, block)
			case C.OSSL_DIGEST_PARAM_XOF, C.OSSL_DIGEST_PARAM_ALGID_ABSENT:
				ok = setIntParam(p, 1)
			}
			if !ok {
				return 0
			}
		}
		return 1
	})
}

//export gofips_cshake_set_ctx_params
func gofips_cshake_set_ctx_params(dctx C.uint64_t, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int {
		c := regGetCshake(uint64(dctx))
		if c == nil {
			return 0
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if !c.set(params) {
			return 0
		}
		return 1
	})
}

//export gofips_cshake_get_ctx_params
func gofips_cshake_get_ctx_params(dctx C.uint64_t, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int {
		c := regGetCshake(uint64(dctx))
		if c == nil {
			return 0
		}
		if params == nil {
			return 1
		}
		var n uint64
		withLock(&c.mu, func() { n = uint64(c.xoflen) })
		for i := 0; i < paramCount(params); i++ {
			p := paramAt(params, i)
			if p.key == nil {
				break
			}
			switch C.GoString(p.key) {
			case C.OSSL_DIGEST_PARAM_XOFLEN, C.OSSL_DIGEST_PARAM_SIZE:
				if !setUint(p, n) {
					return 0
				}
			}
		}
		return 1
	})
}

//export gofips_cshake_settable_ctx_params
func gofips_cshake_settable_ctx_params(dctx C.uint64_t, provctx *C.void) *C.OSSL_PARAM {
	_, _ = dctx, provctx
	return (*C.OSSL_PARAM)(unsafe.Pointer(&C.gofips_cshake_settable_ctx_params_tbl[0]))
}

//export gofips_cshake_gettable_ctx_params
func gofips_cshake_gettable_ctx_params(dctx C.uint64_t, provctx *C.void) *C.OSSL_PARAM {
	_, _ = dctx, provctx
	return (*C.OSSL_PARAM)(unsafe.Pointer(&C.gofips_cshake_gettable_ctx_params_tbl[0]))
}
