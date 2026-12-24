package main

// AES-CMAC (SP 800-38B) and KBKDF (SP 800-108) through the Go Cryptographic
// Module (cmac_module.go), limited to what CAVP tested (SP 5247 Table 6).
//
// CMAC: AES-128 and AES-256 keys, messages up to 64 KiB, tags of 1 to 16
// bytes. The module computes a CMAC in one call, so a context buffers its
// message.
//
// KBKDF: the module has one counter-mode KDF, with a fixed format: CMAC-AES,
// a 16-bit counter before the fixed data, a 1-byte label, a zero separator,
// a 12-byte context, no length field and 32 bytes of output. Any other
// parameters are refused.

// #define OSSL_provider_init SUPPRESSED_OSSL_provider_init
// #include <openssl/core_dispatch.h>
// #undef OSSL_provider_init
// #include <openssl/core_names.h>
// #include <openssl/params.h>
//
// extern const OSSL_PARAM gofips_cmac_settable_ctx_params_tbl[5];
// extern const OSSL_PARAM gofips_cmac_gettable_ctx_params_tbl[3];
// extern const OSSL_PARAM gofips_kbkdf_settable_ctx_params_tbl[11];
// extern const OSSL_PARAM gofips_kbkdf_gettable_ctx_params_tbl[2];
import "C"

import (
	"errors"
	"strings"
	"sync"
	"unsafe"
)

var errNoModuleCMAC = errors.New("the module's AES-CMAC is not available")

const (
	cmacSize       = 16
	cmacMaxMessage = 64 << 10 // 524288 bits
	kbkdfOutput    = 32
	kbkdfContext   = 12
)

// aesCBCKeyLen maps the AES-CBC names OpenSSL's CMAC and KBKDF take as
// "cipher" to the key length, 0 for anything else.
func aesCBCKeyLen(name string) int {
	switch strings.ToUpper(name) {
	case "AES-128-CBC", "AES128", "2.16.840.1.101.3.4.1.2":
		return 16
	case "AES-192-CBC", "AES192", "2.16.840.1.101.3.4.1.22":
		return 24
	case "AES-256-CBC", "AES256", "2.16.840.1.101.3.4.1.42":
		return 32
	}
	return 0
}

// ---- CMAC (OSSL_OP_MAC) ----

type cmacCtx struct {
	mu     sync.Mutex
	keyLen int         // the cipher's key length; 0 until a cipher is set
	mac    *moduleCMAC // nil until keyed
	size   int         // tag length
	buf    []byte
	done   bool // final ran, or an update was refused: only init is accepted
}

func regGetCmac(id uint64) *cmacCtx {
	c, _ := regGet(id).(*cmacCtx)
	return c
}

func (c *cmacCtx) restart() {
	clear(c.buf)
	c.buf, c.done = c.buf[:0], false
}

// configure applies params and an optional key, or changes nothing.
func (c *cmacCtx) configure(params *C.OSSL_PARAM, key []byte, init bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	keyLen, size, mac := c.keyLen, c.size, c.mac
	rekey := key != nil
	if params != nil {
		for i := 0; i < paramCount(params); i++ {
			p := paramAt(params, i)
			if p.key == nil {
				break
			}
			switch C.GoString(p.key) {
			case C.OSSL_MAC_PARAM_CIPHER:
				var name string
				if !getUtf8Param(p, &name) {
					return false
				}
				keyLen = aesCBCKeyLen(name)
				if keyLen != 16 && keyLen != 32 {
					dbg("cmac REFUSED: cipher %q (AES-128-CBC or AES-256-CBC only)", name)
					return false
				}
			case C.OSSL_MAC_PARAM_KEY:
				if p.data_type != C.OSSL_PARAM_OCTET_STRING {
					return false
				}
				if !rekey { // the init argument wins
					key = getOctetParam(p)
				}
				rekey = true
			case C.OSSL_MAC_PARAM_SIZE:
				var n uint64
				if !getUintParam(p, &n) || n < 1 || n > cmacSize {
					return false
				}
				size = int(n)
			case C.OSSL_MAC_PARAM_XOF:
				return false
			}
		}
	}
	if rekey {
		if keyLen == 0 || len(key) != keyLen {
			dbg("cmac REFUSED: %d-byte key for a cipher with %d", len(key), keyLen)
			return false
		}
		m, err := newModuleCMAC(key)
		if err != nil {
			return false
		}
		mac = m
	} else if keyLen != c.keyLen {
		mac = nil // another cipher needs its own key
	}
	if init && mac == nil {
		return false
	}
	c.keyLen, c.size, c.mac = keyLen, size, mac
	if init || rekey {
		c.restart()
	}
	return true
}

//export gofips_cmac_newctx
func gofips_cmac_newctx(provctx *C.void) C.uint64_t {
	return handleGuard(func() C.uint64_t {
		_ = provctx
		return C.uint64_t(regPut(&cmacCtx{size: cmacSize}))
	})
}

//export gofips_cmac_dupctx
func gofips_cmac_dupctx(src C.uint64_t) C.uint64_t {
	return handleGuard(func() C.uint64_t {
		s := regGetCmac(uint64(src))
		if s == nil {
			return 0
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		return C.uint64_t(regPut(&cmacCtx{keyLen: s.keyLen, mac: s.mac, size: s.size,
			buf: append([]byte(nil), s.buf...), done: s.done}))
	})
}

//export gofips_cmac_freectx
func gofips_cmac_freectx(mctx C.uint64_t) {
	if c := regGetCmac(uint64(mctx)); c != nil {
		withLock(&c.mu, func() { c.restart(); c.buf, c.mac = nil, nil })
	}
	regDel(uint64(mctx))
}

//export gofips_cmac_init
func gofips_cmac_init(mctx C.uint64_t, key *C.uchar, keylen C.size_t, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int {
		c := regGetCmac(uint64(mctx))
		if c == nil {
			return 0
		}
		var k []byte
		if key != nil {
			if keylen != 16 && keylen != 32 {
				return 0
			}
			k = unsafe.Slice((*byte)(unsafe.Pointer(key)), int(keylen))
		}
		if !c.configure(params, k, true) {
			return 0
		}
		return 1
	})
}

//export gofips_cmac_update
func gofips_cmac_update(mctx C.uint64_t, in *C.uchar, inl C.size_t) C.int {
	return opGuard(func() C.int {
		c := regGetCmac(uint64(mctx))
		if c == nil || (in == nil && inl > 0) {
			return 0
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.mac == nil || c.done {
			return 0
		}
		if uint64(inl) > uint64(cmacMaxMessage-len(c.buf)) {
			dbg("cmac REFUSED: message over %d bytes", cmacMaxMessage)
			c.restart()
			c.done = true
			return 0
		}
		c.buf = append(c.buf, unsafe.Slice((*byte)(unsafe.Pointer(in)), int(inl))...)
		return 1
	})
}

//export gofips_cmac_final
func gofips_cmac_final(mctx C.uint64_t, out *C.uchar, outl *C.size_t, outsz C.size_t) C.int {
	return opGuard(func() C.int {
		c := regGetCmac(uint64(mctx))
		if c == nil || out == nil || outl == nil {
			return 0
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.mac == nil || c.done || uint64(outsz) < uint64(c.size) {
			return 0
		}
		tag := c.mac.mac(c.buf)
		copy(unsafe.Slice((*byte)(unsafe.Pointer(out)), c.size), tag[:c.size])
		*outl = C.size_t(c.size)
		c.restart()
		c.done = true
		recordOp("mac")
		return 1
	})
}

//export gofips_cmac_set_ctx_params
func gofips_cmac_set_ctx_params(mctx C.uint64_t, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int {
		c := regGetCmac(uint64(mctx))
		if c == nil || !c.configure(params, nil, false) {
			return 0
		}
		return 1
	})
}

// Both sizes are 0 until the context has a key, as in the default provider.
//
//export gofips_cmac_get_ctx_params
func gofips_cmac_get_ctx_params(mctx C.uint64_t, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int {
		c := regGetCmac(uint64(mctx))
		if c == nil {
			return 0
		}
		if params == nil {
			return 1
		}
		var size, block uint64
		withLock(&c.mu, func() {
			if c.mac != nil {
				size, block = uint64(c.size), cmacSize
			}
		})
		for i := 0; i < paramCount(params); i++ {
			p := paramAt(params, i)
			if p.key == nil {
				break
			}
			switch C.GoString(p.key) {
			case C.OSSL_MAC_PARAM_SIZE:
				if !setUint(p, size) {
					return 0
				}
			case C.OSSL_MAC_PARAM_BLOCK_SIZE:
				if !setUint(p, block) {
					return 0
				}
			}
		}
		return 1
	})
}

//export gofips_cmac_settable_ctx_params
func gofips_cmac_settable_ctx_params(mctx C.uint64_t, provctx *C.void) *C.OSSL_PARAM {
	_, _ = mctx, provctx
	return (*C.OSSL_PARAM)(unsafe.Pointer(&C.gofips_cmac_settable_ctx_params_tbl[0]))
}

//export gofips_cmac_gettable_ctx_params
func gofips_cmac_gettable_ctx_params(mctx C.uint64_t, provctx *C.void) *C.OSSL_PARAM {
	_, _ = mctx, provctx
	return (*C.OSSL_PARAM)(unsafe.Pointer(&C.gofips_cmac_gettable_ctx_params_tbl[0]))
}

// ---- KBKDF (OSSL_OP_KDF) ----

// kbkdfParams holds what the caller set. OpenSSL defaults to a 32-bit
// counter and a length field, neither of which the module has, so r and
// use-l must be set.
type kbkdfParams struct {
	keyLen   int
	mac      bool
	r16, noL bool
	label    []byte
	context  []byte
	key      []byte
}

type kbkdfCtx struct {
	mu sync.Mutex
	kbkdfParams
}

func regGetKbkdf(id uint64) *kbkdfCtx {
	c, _ := regGet(id).(*kbkdfCtx)
	return c
}

func (c *kbkdfCtx) wipe() {
	clear(c.key)
	c.kbkdfParams = kbkdfParams{}
}

// set applies params, or changes nothing.
func (c *kbkdfCtx) set(params *C.OSSL_PARAM) bool {
	if params == nil {
		return true
	}
	n := c.kbkdfParams
	infos, rekey := 0, false
	for i := 0; i < paramCount(params); i++ {
		p := paramAt(params, i)
		if p.key == nil {
			break
		}
		name := C.GoString(p.key)
		ok := true
		switch name {
		case C.OSSL_KDF_PARAM_MAC, C.OSSL_KDF_PARAM_MODE, C.OSSL_KDF_PARAM_CIPHER:
			var v string
			if !getUtf8Param(p, &v) {
				return false
			}
			switch name {
			case C.OSSL_KDF_PARAM_MAC:
				n.mac = strings.EqualFold(v, "CMAC")
				ok = n.mac
			case C.OSSL_KDF_PARAM_MODE:
				ok = strings.EqualFold(v, "counter")
			default:
				n.keyLen = aesCBCKeyLen(v)
				ok = n.keyLen != 0
			}
		case C.OSSL_KDF_PARAM_KBKDF_USE_L, C.OSSL_KDF_PARAM_KBKDF_USE_SEPARATOR, "r": // OSSL_KDF_PARAM_KBKDF_R (newer headers)
			var v uint64
			if !getUintParam(p, &v) {
				return false
			}
			switch name {
			case C.OSSL_KDF_PARAM_KBKDF_USE_L:
				n.noL = v == 0
				ok = n.noL
			case C.OSSL_KDF_PARAM_KBKDF_USE_SEPARATOR:
				ok = v != 0
			default:
				n.r16 = v == 16
				ok = n.r16
			}
		case C.OSSL_KDF_PARAM_KEY:
			n.key, rekey = append([]byte(nil), getOctetParam(p)...), true
		case C.OSSL_KDF_PARAM_SALT:
			n.label = append([]byte(nil), getOctetParam(p)...)
			ok = len(n.label) == 1
		case C.OSSL_KDF_PARAM_INFO:
			n.context = append([]byte(nil), getOctetParam(p)...)
			infos++
			ok = len(n.context) == kbkdfContext && infos == 1
		case C.OSSL_KDF_PARAM_SEED:
			ok = p.data_size == 0
		case C.OSSL_KDF_PARAM_PROPERTIES:
		default:
			ok = false
		}
		if !ok {
			dbg("kbkdf REFUSED: %s is outside the module's counter KDF", name)
			return false
		}
	}
	if rekey {
		clear(c.key)
	}
	c.kbkdfParams = n
	return true
}

//export gofips_kbkdf_newctx
func gofips_kbkdf_newctx(provctx *C.void) C.uint64_t {
	return handleGuard(func() C.uint64_t {
		_ = provctx
		return C.uint64_t(regPut(&kbkdfCtx{}))
	})
}

//export gofips_kbkdf_dupctx
func gofips_kbkdf_dupctx(src C.uint64_t) C.uint64_t {
	return handleGuard(func() C.uint64_t {
		s := regGetKbkdf(uint64(src))
		if s == nil {
			return 0
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		n := &kbkdfCtx{kbkdfParams: s.kbkdfParams}
		n.key = append([]byte(nil), s.key...) // wiped separately
		return C.uint64_t(regPut(n))
	})
}

//export gofips_kbkdf_freectx
func gofips_kbkdf_freectx(kctx C.uint64_t) {
	if c := regGetKbkdf(uint64(kctx)); c != nil {
		withLock(&c.mu, c.wipe)
	}
	regDel(uint64(kctx))
}

//export gofips_kbkdf_reset
func gofips_kbkdf_reset(kctx C.uint64_t) {
	if c := regGetKbkdf(uint64(kctx)); c != nil {
		withLock(&c.mu, c.wipe)
	}
}

//export gofips_kbkdf_set_ctx_params
func gofips_kbkdf_set_ctx_params(kctx C.uint64_t, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int {
		c := regGetKbkdf(uint64(kctx))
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

//export gofips_kbkdf_derive
func gofips_kbkdf_derive(kctx C.uint64_t, key *C.uchar, keylen C.size_t, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int {
		c := regGetKbkdf(uint64(kctx))
		if c == nil || key == nil {
			return 0
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if !c.set(params) {
			return 0
		}
		if !c.mac || !c.r16 || !c.noL || len(c.label) != 1 || len(c.context) != kbkdfContext ||
			c.keyLen == 0 || len(c.key) != c.keyLen || keylen != kbkdfOutput {
			dbg("kbkdf REFUSED: incomplete, or outside the module's counter KDF")
			return 0
		}
		out, err := moduleCounterKDF(c.key, c.label[0], [kbkdfContext]byte(c.context))
		if err != nil {
			return 0
		}
		copy(unsafe.Slice((*byte)(unsafe.Pointer(key)), kbkdfOutput), out[:])
		clear(out[:])
		recordOp("kdf")
		return 1
	})
}

//export gofips_kbkdf_get_ctx_params
func gofips_kbkdf_get_ctx_params(kctx C.uint64_t, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int {
		if regGetKbkdf(uint64(kctx)) == nil || params == nil {
			return 0
		}
		for i := 0; i < paramCount(params); i++ {
			p := paramAt(params, i)
			if p.key == nil {
				break
			}
			if C.GoString(p.key) == C.OSSL_KDF_PARAM_SIZE && !setUint(p, kbkdfOutput) {
				return 0
			}
		}
		return 1
	})
}

//export gofips_kbkdf_settable_ctx_params
func gofips_kbkdf_settable_ctx_params(kctx C.uint64_t, provctx *C.void) *C.OSSL_PARAM {
	_, _ = kctx, provctx
	return (*C.OSSL_PARAM)(unsafe.Pointer(&C.gofips_kbkdf_settable_ctx_params_tbl[0]))
}

//export gofips_kbkdf_gettable_ctx_params
func gofips_kbkdf_gettable_ctx_params(kctx C.uint64_t, provctx *C.void) *C.OSSL_PARAM {
	_, _ = kctx, provctx
	return (*C.OSSL_PARAM)(unsafe.Pointer(&C.gofips_kbkdf_gettable_ctx_params_tbl[0]))
}
