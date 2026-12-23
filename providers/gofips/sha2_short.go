package main

// SHA-224, SHA-512/224 and SHA-512/256 (OSSL_OP_DIGEST). The variant is the
// one the C side passes: 224, 512224 or 512256.

// #define OSSL_provider_init SUPPRESSED_OSSL_provider_init
// #include <openssl/core_dispatch.h>
// #undef OSSL_provider_init
// #include <openssl/core_names.h>
// #include <openssl/params.h>
import "C"

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding"
	"hash"
	"sync"
	"unsafe"
)

type sha2ShortCtx struct {
	mu      sync.Mutex
	variant int
	h       hash.Hash
}

func sha2ShortNew(variant int) hash.Hash {
	switch variant {
	case 224:
		return sha256.New224()
	case 512224:
		return sha512.New512_224()
	case 512256:
		return sha512.New512_256()
	}
	return nil
}

func regGetSHA2Short(id uint64) *sha2ShortCtx {
	c, _ := regGet(id).(*sha2ShortCtx)
	return c
}

//export gofips_sha2short_newctx
func gofips_sha2short_newctx(variant C.int) C.uint64_t {
	return handleGuard(func() C.uint64_t {
		h := sha2ShortNew(int(variant))
		if h == nil {
			return 0
		}
		return C.uint64_t(regPut(&sha2ShortCtx{variant: int(variant), h: h}))
	})
}

//export gofips_sha2short_init
func gofips_sha2short_init(dctx C.uint64_t, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int {
		c := regGetSHA2Short(uint64(dctx))
		if c == nil {
			return 0
		}
		withLock(&c.mu, func() { c.h = sha2ShortNew(c.variant) })
		return 1
	})
}

//export gofips_sha2short_update
func gofips_sha2short_update(dctx C.uint64_t, in *C.uchar, inl C.size_t) C.int {
	return opGuard(func() C.int {
		c := regGetSHA2Short(uint64(dctx))
		if c == nil || (in == nil && inl > 0) {
			return 0
		}
		b := unsafe.Slice((*byte)(unsafe.Pointer(in)), int(inl))
		withLock(&c.mu, func() { _, _ = c.h.Write(b) })
		return 1
	})
}

//export gofips_sha2short_final
func gofips_sha2short_final(dctx C.uint64_t, out *C.uchar, outl *C.size_t, outsz C.size_t) C.int {
	return opGuard(func() C.int {
		c := regGetSHA2Short(uint64(dctx))
		if c == nil || out == nil || outl == nil {
			return 0
		}
		var sum []byte
		withLock(&c.mu, func() { sum = c.h.Sum(nil) })
		if int(outsz) < len(sum) {
			return 0
		}
		copy(unsafe.Slice((*byte)(unsafe.Pointer(out)), len(sum)), sum)
		*outl = C.size_t(len(sum))
		recordOp("digest")
		return 1
	})
}

//export gofips_sha2short_dupctx
func gofips_sha2short_dupctx(src C.uint64_t) C.uint64_t {
	return handleGuard(func() C.uint64_t {
		s := regGetSHA2Short(uint64(src))
		if s == nil {
			return 0
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		state, err := s.h.(encoding.BinaryMarshaler).MarshalBinary()
		if err != nil {
			return 0
		}
		n := &sha2ShortCtx{variant: s.variant, h: sha2ShortNew(s.variant)}
		if err := n.h.(encoding.BinaryUnmarshaler).UnmarshalBinary(state); err != nil {
			return 0
		}
		return C.uint64_t(regPut(n))
	})
}

//export gofips_sha2short_freectx
func gofips_sha2short_freectx(dctx C.uint64_t) {
	regDel(uint64(dctx))
}

//export gofips_sha2short_get_params
func gofips_sha2short_get_params(variant C.int, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int {
		h := sha2ShortNew(int(variant))
		if h == nil {
			return 0
		}
		return digestParams(params, uint64(h.Size()), uint64(h.BlockSize()))
	})
}
