package main

// AES-CBC and AES-CTR (128, 192 and 256-bit keys). crypto/cipher runs both
// modes inside the Go Cryptographic Module when the block is the module's
// AES, which aes.NewCipher returns.

// #define OSSL_provider_init SUPPRESSED_OSSL_provider_init
// #include <openssl/core_dispatch.h>
// #undef OSSL_provider_init
// #include <openssl/core_names.h>
// #include <openssl/evp.h>
// #include <openssl/params.h>
// #include <stdlib.h>
//
// extern const OSSL_PARAM gofips_aesmode_gettable_params_tbl[5];
// extern const OSSL_PARAM gofips_aesmode_gettable_ctx_params_tbl[7];
// extern const OSSL_PARAM gofips_aesmode_settable_ctx_params_tbl[4];
import "C"

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"math/bits"
	"sync"
	"unsafe"
)

const aesBlock = 16

// ctrStream is an AES-CTR keystream with a known position, so that a copy
// can continue from the same byte. cipher.Stream itself cannot be copied.
type ctrStream struct {
	block cipher.Block
	iv    [aesBlock]byte
	pos   uint64
	s     cipher.Stream
}

func newCTRStream(block cipher.Block, iv []byte) *ctrStream {
	c := &ctrStream{block: block}
	copy(c.iv[:], iv)
	c.s = cipher.NewCTR(block, c.iv[:])
	return c
}

func (c *ctrStream) xor(dst, src []byte) {
	c.s.XORKeyStream(dst, src)
	c.pos += uint64(len(src))
}

// counter is the counter block for the next byte.
func (c *ctrStream) counter() []byte { return c.counterAt(c.pos / aesBlock) }

// unused is the first counter block whose keystream is untouched.
func (c *ctrStream) unused() []byte { return c.counterAt((c.pos + aesBlock - 1) / aesBlock) }

func (c *ctrStream) counterAt(block uint64) []byte {
	lo, carry := bits.Add64(binary.BigEndian.Uint64(c.iv[8:]), block, 0)
	out := binary.BigEndian.AppendUint64(nil, binary.BigEndian.Uint64(c.iv[:8])+carry)
	return binary.BigEndian.AppendUint64(out, lo)
}

func (c *ctrStream) clone() *ctrStream {
	if c == nil {
		return nil
	}
	n := &ctrStream{block: c.block, iv: c.iv, pos: c.pos, s: cipher.NewCTR(c.block, c.counter())}
	if skip := c.pos % aesBlock; skip != 0 {
		var b [aesBlock]byte
		n.s.XORKeyStream(b[:skip], b[:skip])
	}
	return n
}

type aesModeCtx struct {
	mu     sync.Mutex
	ctr    bool // CTR; otherwise CBC
	keyLen int
	enc    bool
	noPad  bool // CBC: PKCS#7 padding turned off
	block  cipher.Block
	iv0    []byte // the IV as set; CBC returns to it at a re-init without one
	iv     []byte // CBC: the current chaining value
	buf    []byte // CBC: input not yet processed
	stream *ctrStream
	ivOut  ivBuffers
}

func regGetAESMode(id uint64) *aesModeCtx {
	c, _ := regGet(id).(*aesModeCtx)
	return c
}

// restart begins a message. Without a new IV, CBC returns to the last one
// and CTR continues with the next unused counter block, as in OpenSSL: from
// the same counter it would repeat keystream.
func (c *aesModeCtx) restart(newIV bool) {
	iv := c.iv0
	if c.stream != nil && !newIV {
		iv = c.stream.unused()
	}
	c.buf = nil
	c.iv = append([]byte(nil), iv...)
	c.stream = nil
	if c.ctr && c.block != nil && iv != nil {
		c.stream = newCTRStream(c.block, iv)
	}
}

func (c *aesModeCtx) ready() bool { return c.block != nil && c.iv0 != nil }

// blocks runs whole CBC blocks and advances the chaining value. dst may be
// src.
func (c *aesModeCtx) blocks(dst, src []byte) {
	if len(src) == 0 {
		return
	}
	if c.enc {
		cipher.NewCBCEncrypter(c.block, c.iv).CryptBlocks(dst, src)
		c.iv = append(c.iv[:0], dst[len(src)-aesBlock:len(src)]...)
		return
	}
	next := append([]byte(nil), src[len(src)-aesBlock:]...)
	cipher.NewCBCDecrypter(c.block, c.iv).CryptBlocks(dst, src)
	c.iv = next
}

//export gofips_aesmode_newctx
func gofips_aesmode_newctx(ctr C.int, keyLen C.int) C.uint64_t {
	return handleGuard(func() C.uint64_t {
		return C.uint64_t(regPut(&aesModeCtx{ctr: ctr != 0, keyLen: int(keyLen)}))
	})
}

//export gofips_aesmode_freectx
func gofips_aesmode_freectx(cctx C.uint64_t) {
	if c := regGetAESMode(uint64(cctx)); c != nil {
		withLock(&c.mu, func() {
			clear(c.buf)
			c.block, c.stream, c.buf = nil, nil, nil
			c.ivOut.free()
		})
	}
	regDel(uint64(cctx))
}

//export gofips_aesmode_dupctx
func gofips_aesmode_dupctx(cctx C.uint64_t) C.uint64_t {
	return handleGuard(func() C.uint64_t {
		s := regGetAESMode(uint64(cctx))
		if s == nil {
			return 0
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		n := &aesModeCtx{ctr: s.ctr, keyLen: s.keyLen, enc: s.enc, noPad: s.noPad, block: s.block,
			iv0: append([]byte(nil), s.iv0...), iv: append([]byte(nil), s.iv...),
			buf: append([]byte(nil), s.buf...), stream: s.stream.clone()}
		return C.uint64_t(regPut(n))
	})
}

//export gofips_aesmode_encrypt_init
func gofips_aesmode_encrypt_init(cctx C.uint64_t, key *C.uchar, keylen C.size_t, iv *C.uchar, ivlen C.size_t, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int { return aesModeInit(cctx, key, keylen, iv, ivlen, params, true) })
}

//export gofips_aesmode_decrypt_init
func gofips_aesmode_decrypt_init(cctx C.uint64_t, key *C.uchar, keylen C.size_t, iv *C.uchar, ivlen C.size_t, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int { return aesModeInit(cctx, key, keylen, iv, ivlen, params, false) })
}

// aesModeInit takes the key and the IV together or in separate calls. Every
// check runs before the ctx changes.
func aesModeInit(cctx C.uint64_t, key *C.uchar, keylen C.size_t, iv *C.uchar, ivlen C.size_t, params *C.OSSL_PARAM, enc bool) C.int {
	c := regGetAESMode(uint64(cctx))
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	noPad, _, ok := aesModeParams(c, params)
	if !ok {
		return 0
	}
	block := c.block
	if key != nil {
		if int(keylen) != c.keyLen {
			return 0
		}
		k := append([]byte(nil), unsafe.Slice((*byte)(unsafe.Pointer(key)), c.keyLen)...)
		defer clear(k)
		var err error
		if block, err = aes.NewCipher(k); err != nil {
			return 0
		}
	}
	iv0 := c.iv0
	if iv != nil {
		if ivlen != aesBlock {
			return 0
		}
		iv0 = append([]byte(nil), unsafe.Slice((*byte)(unsafe.Pointer(iv)), aesBlock)...)
	}
	c.noPad, c.block, c.iv0, c.enc = noPad, block, iv0, enc
	c.restart(iv != nil)
	return 1
}

//export gofips_aesmode_update
func gofips_aesmode_update(cctx C.uint64_t, out *C.uchar, outl *C.size_t, outsz C.size_t, in *C.uchar, inl C.size_t) C.int {
	return opGuard(func() C.int { return aesModeUpdate(cctx, out, outl, outsz, in, inl) })
}

func aesModeUpdate(cctx C.uint64_t, out *C.uchar, outl *C.size_t, outsz C.size_t, in *C.uchar, inl C.size_t) C.int {
	c := regGetAESMode(uint64(cctx))
	if c == nil || outl == nil {
		return 0
	}
	*outl = 0
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.ready() {
		return 0
	}
	if inl == 0 {
		return 1
	}
	if in == nil || out == nil {
		return 0
	}
	src := unsafe.Slice((*byte)(unsafe.Pointer(in)), int(inl))
	dst := unsafe.Slice((*byte)(unsafe.Pointer(out)), int(outsz))
	// The input is copied first: EVP lets the output buffer be the input,
	// and CBC output is offset from it by the buffered bytes.
	if c.ctr {
		if len(dst) < len(src) {
			return 0
		}
		data := append([]byte(nil), src...)
		c.stream.xor(data, data)
		copy(dst, data)
		*outl = inl
		return 1
	}
	n := (len(c.buf) + len(src)) / aesBlock * aesBlock
	if !c.enc && !c.noPad && n > 0 && n == len(c.buf)+len(src) {
		n -= aesBlock // the last block may be padding: final removes it
	}
	if len(dst) < n {
		return 0
	}
	data := append(append(make([]byte, 0, len(c.buf)+len(src)), c.buf...), src...)
	c.blocks(data[:n], data[:n])
	copy(dst, data[:n])
	c.buf = append([]byte(nil), data[n:]...)
	clear(data)
	*outl = C.size_t(n)
	return 1
}

//export gofips_aesmode_final
func gofips_aesmode_final(cctx C.uint64_t, out *C.uchar, outl *C.size_t, outsz C.size_t) C.int {
	return opGuard(func() C.int { return aesModeFinal(cctx, out, outl, outsz) })
}

func aesModeFinal(cctx C.uint64_t, out *C.uchar, outl *C.size_t, outsz C.size_t) C.int {
	c := regGetAESMode(uint64(cctx))
	if c == nil || outl == nil {
		return 0
	}
	*outl = 0
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.ready() {
		return 0
	}
	last := c.buf
	switch {
	case c.ctr:
	case c.noPad:
		if len(last) != 0 {
			return 0
		}
	case c.enc:
		if out == nil || outsz < aesBlock {
			return 0
		}
		pad := aesBlock - len(last)
		for i := 0; i < pad; i++ {
			last = append(last, byte(pad))
		}
		c.blocks(last, last)
	default:
		if len(last) != aesBlock {
			return 0
		}
		pt := make([]byte, aesBlock)
		defer clear(pt)
		c.blocks(pt, last)
		pad := int(pt[aesBlock-1])
		if pad == 0 || pad > aesBlock {
			return 0
		}
		for _, b := range pt[aesBlock-pad:] {
			if int(b) != pad {
				return 0
			}
		}
		last = pt[:aesBlock-pad]
	}
	if len(last) > 0 {
		if out == nil || int(outsz) < len(last) {
			return 0
		}
		copy(unsafe.Slice((*byte)(unsafe.Pointer(out)), len(last)), last)
	}
	*outl = C.size_t(len(last))
	c.buf = nil
	recordOp("cipher")
	return 1
}

// gofips_aesmode_cipher serves EVP_Cipher: the mode over exactly the bytes
// given, with no padding or buffering.
//
//export gofips_aesmode_cipher
func gofips_aesmode_cipher(cctx C.uint64_t, out *C.uchar, outl *C.size_t, outsz C.size_t, in *C.uchar, inl C.size_t) C.int {
	return opGuard(func() C.int { return aesModeCipher(cctx, out, outl, outsz, in, inl) })
}

func aesModeCipher(cctx C.uint64_t, out *C.uchar, outl *C.size_t, outsz C.size_t, in *C.uchar, inl C.size_t) C.int {
	c := regGetAESMode(uint64(cctx))
	if c == nil || outl == nil {
		return 0
	}
	*outl = 0
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.ready() || in == nil || out == nil || outsz < inl || len(c.buf) != 0 || (!c.ctr && inl%aesBlock != 0) {
		return 0
	}
	data := append([]byte(nil), unsafe.Slice((*byte)(unsafe.Pointer(in)), int(inl))...)
	if c.ctr {
		c.stream.xor(data, data)
	} else {
		c.blocks(data, data)
	}
	copy(unsafe.Slice((*byte)(unsafe.Pointer(out)), len(data)), data)
	*outl = inl
	recordOp("cipher")
	return 1
}

//export gofips_aesmode_get_params
func gofips_aesmode_get_params(ctr C.int, keyLen C.int, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int {
		mode, block := uint64(C.EVP_CIPH_CBC_MODE), uint64(aesBlock)
		if ctr != 0 {
			mode, block = uint64(C.EVP_CIPH_CTR_MODE), 1
		}
		ok := params != nil
		for i := 0; ok && i < paramCount(params); i++ {
			p := paramAt(params, i)
			switch C.GoString(p.key) {
			case C.OSSL_CIPHER_PARAM_MODE:
				ok = setUint32(p, mode)
			case C.OSSL_CIPHER_PARAM_KEYLEN:
				ok = setUint(p, uint64(keyLen))
			case C.OSSL_CIPHER_PARAM_IVLEN:
				ok = setUint(p, aesBlock)
			case C.OSSL_CIPHER_PARAM_BLOCK_SIZE:
				ok = setUint(p, block)
			}
		}
		return boolInt(ok)
	})
}

//export gofips_aesmode_get_ctx_params
func gofips_aesmode_get_ctx_params(cctx C.uint64_t, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int {
		c := regGetAESMode(uint64(cctx))
		if c == nil || params == nil {
			return 0
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		ok := true
		for i := 0; ok && i < paramCount(params); i++ {
			p := paramAt(params, i)
			switch C.GoString(p.key) {
			case C.OSSL_CIPHER_PARAM_KEYLEN:
				ok = setUint(p, uint64(c.keyLen))
			case C.OSSL_CIPHER_PARAM_IVLEN:
				ok = setUint(p, aesBlock)
			case C.OSSL_CIPHER_PARAM_PADDING:
				pad := uint64(1)
				if c.noPad {
					pad = 0
				}
				ok = setUint(p, pad)
			case C.OSSL_CIPHER_PARAM_NUM:
				num := uint64(0)
				if c.stream != nil {
					num = c.stream.pos % aesBlock
				}
				ok = setUint(p, num)
			case C.OSSL_CIPHER_PARAM_IV:
				ok = c.ivOut.set(p, 0, c.iv0)
			case C.OSSL_CIPHER_PARAM_UPDATED_IV:
				iv := c.iv
				if c.stream != nil {
					iv = c.stream.unused()
				}
				ok = c.ivOut.set(p, 1, iv)
			case C.OSSL_CIPHER_PARAM_TLS_MAC:
				ok = false // TLS CBC record mode is not served
			}
		}
		return boolInt(ok)
	})
}

//export gofips_aesmode_set_ctx_params
func gofips_aesmode_set_ctx_params(cctx C.uint64_t, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int {
		c := regGetAESMode(uint64(cctx))
		if c == nil {
			return 0
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		noPad, skip, ok := aesModeParams(c, params)
		if ok {
			c.noPad = noPad
			if skip && c.stream != nil {
				c.stream = newCTRStream(c.block, c.stream.unused())
			}
		}
		return boolInt(ok)
	})
}

// aesModeParams reads the settable parameters without changing the ctx. skip
// asks CTR to drop the rest of the current keystream block (num set to 0).
func aesModeParams(c *aesModeCtx, params *C.OSSL_PARAM) (noPad, skip, ok bool) {
	noPad = c.noPad
	if params == nil {
		return noPad, false, true
	}
	for i := 0; i < paramCount(params); i++ {
		p := paramAt(params, i)
		var v uint64
		switch C.GoString(p.key) {
		case C.OSSL_CIPHER_PARAM_PADDING:
			if !getUintParam(p, &v) {
				return false, false, false
			}
			noPad = v == 0
		case C.OSSL_CIPHER_PARAM_KEYLEN:
			if !getUintParam(p, &v) || v != uint64(c.keyLen) {
				return false, false, false
			}
		case C.OSSL_CIPHER_PARAM_NUM:
			if !getUintParam(p, &v) || v != 0 {
				return false, false, false
			}
			skip = true
		case C.OSSL_CIPHER_PARAM_TLS_MAC_SIZE:
			if !getUintParam(p, &v) || v != 0 {
				return false, false, false
			}
		case C.OSSL_CIPHER_PARAM_TLS_VERSION:
			// libssl's CBC record mode (MAC-then-encrypt, padding removed
			// by the provider) is not served.
			return false, false, false
		}
	}
	return noPad, skip, true
}

//export gofips_aesmode_gettable_params
func gofips_aesmode_gettable_params(provctx *C.void) *C.OSSL_PARAM {
	return (*C.OSSL_PARAM)(unsafe.Pointer(&C.gofips_aesmode_gettable_params_tbl[0]))
}

//export gofips_aesmode_gettable_ctx_params
func gofips_aesmode_gettable_ctx_params(cctx C.uint64_t, provctx *C.void) *C.OSSL_PARAM {
	return (*C.OSSL_PARAM)(unsafe.Pointer(&C.gofips_aesmode_gettable_ctx_params_tbl[0]))
}

//export gofips_aesmode_settable_ctx_params
func gofips_aesmode_settable_ctx_params(cctx C.uint64_t, provctx *C.void) *C.OSSL_PARAM {
	return (*C.OSSL_PARAM)(unsafe.Pointer(&C.gofips_aesmode_settable_ctx_params_tbl[0]))
}

func boolInt(ok bool) C.int {
	if ok {
		return 1
	}
	return 0
}

// ivBuffers holds the C copies of a ctx's IV (0) and updated IV (1) that an
// OCTET_PTR query, EVP_CIPHER_CTX_iv, points into. They live until freectx.
type ivBuffers [2]unsafe.Pointer

func (b *ivBuffers) ptr(slot int, iv []byte) unsafe.Pointer {
	if b[slot] == nil {
		b[slot] = C.malloc(aesBlock)
	}
	buf := unsafe.Slice((*byte)(b[slot]), aesBlock)
	clear(buf)
	copy(buf, iv)
	return b[slot]
}

func (b *ivBuffers) free() {
	for i, p := range b {
		if p != nil {
			C.free(p)
			b[i] = nil
		}
	}
}

// set answers an IV query as the default provider does: a copy for
// OCTET_STRING, a pointer for OCTET_PTR, an error when no IV is set.
func (b *ivBuffers) set(p *C.OSSL_PARAM, slot int, iv []byte) bool {
	switch {
	case len(iv) == 0:
		return false
	case p.data_type == C.OSSL_PARAM_OCTET_STRING:
		return setOctet(p, iv)
	case p.data_type == C.OSSL_PARAM_OCTET_PTR && p.data != nil:
		*(*unsafe.Pointer)(unsafe.Pointer(p.data)) = b.ptr(slot, iv)
		p.return_size = C.size_t(len(iv))
		return true
	}
	return false
}
