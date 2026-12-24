package main

// SHA-2 digests (OSSL_OP_DIGEST) in the Go Cryptographic Module. sha2_dispatch.c
// holds the OpenSSL context and collects short input, because each call from C
// into Go takes a process-wide lock in the Go runtime. Most digests therefore
// need one call: sha2_final with the whole message. Longer messages get a Go
// hash state, which C knows by its handle.
//
// The variant is the one the C side passes: 224, 256, 384, 512, 512224 or
// 512256.

// #define OSSL_provider_init SUPPRESSED_OSSL_provider_init
// #include <openssl/core_dispatch.h>
// #undef OSSL_provider_init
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

type sha2Ctx struct {
	mu sync.Mutex
	h  hash.Hash
}

func sha2New(variant int) hash.Hash {
	switch variant {
	case 224:
		return sha256.New224()
	case 256:
		return sha256.New()
	case 384:
		return sha512.New384()
	case 512:
		return sha512.New()
	case 512224:
		return sha512.New512_224()
	case 512256:
		return sha512.New512_256()
	}
	return nil
}

func regGetSHA2(id uint64) *sha2Ctx {
	c, _ := regGet(id).(*sha2Ctx)
	return c
}

// sha2Sum hashes one message into out and returns the digest's size, or 0.
func sha2Sum(variant int, msg, out []byte) int {
	switch variant {
	case 224:
		s := sha256.Sum224(msg)
		return copy(out, s[:])
	case 256:
		s := sha256.Sum256(msg)
		return copy(out, s[:])
	case 384:
		s := sha512.Sum384(msg)
		return copy(out, s[:])
	case 512:
		s := sha512.Sum512(msg)
		return copy(out, s[:])
	case 512224:
		s := sha512.Sum512_224(msg)
		return copy(out, s[:])
	case 512256:
		s := sha512.Sum512_256(msg)
		return copy(out, s[:])
	}
	return 0
}

func cBytes(p *C.uchar, n C.size_t) []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(p)), int(n))
}

// gofips_sha2_write hashes buf and then in, creating the hash state when
// *handle is 0.
//
//export gofips_sha2_write
func gofips_sha2_write(handle *C.uint64_t, variant C.int, buf *C.uchar, n C.size_t, in *C.uchar, inl C.size_t) C.int {
	return opGuard(func() C.int {
		if *handle == 0 {
			h := sha2New(int(variant))
			if h == nil {
				return 0
			}
			*handle = C.uint64_t(regPut(&sha2Ctx{h: h}))
		}
		c := regGetSHA2(uint64(*handle))
		if c == nil {
			return 0
		}
		withLock(&c.mu, func() {
			_, _ = c.h.Write(cBytes(buf, n))
			_, _ = c.h.Write(cBytes(in, inl))
		})
		return 1
	})
}

// gofips_sha2_final hashes buf and writes the digest to out, which has room
// for it. It releases the hash state, if there is one.
//
//export gofips_sha2_final
func gofips_sha2_final(handle C.uint64_t, variant C.int, buf *C.uchar, n C.size_t, out *C.uchar) C.int {
	return opGuard(func() C.int {
		var size int
		if handle == 0 {
			size = sha2Sum(int(variant), cBytes(buf, n), cBytes(out, 64))
		} else if c := regGetSHA2(uint64(handle)); c != nil {
			withLock(&c.mu, func() {
				_, _ = c.h.Write(cBytes(buf, n))
				var sum [64]byte
				size = copy(cBytes(out, 64), c.h.Sum(sum[:0]))
			})
			regDel(uint64(handle))
		}
		if size == 0 {
			return 0
		}
		if variant == 256 {
			recordCall()
		} else {
			recordOp("digest")
		}
		return 1
	})
}

//export gofips_sha2_dup
func gofips_sha2_dup(src C.uint64_t, variant C.int) C.uint64_t {
	return handleGuard(func() C.uint64_t {
		s := regGetSHA2(uint64(src))
		if s == nil {
			return 0
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		state, err := s.h.(encoding.BinaryMarshaler).MarshalBinary()
		if err != nil {
			return 0
		}
		h := sha2New(int(variant))
		if err := h.(encoding.BinaryUnmarshaler).UnmarshalBinary(state); err != nil {
			return 0
		}
		return C.uint64_t(regPut(&sha2Ctx{h: h}))
	})
}

//export gofips_sha2_free
func gofips_sha2_free(handle C.uint64_t) { regDel(uint64(handle)) }

//export gofips_sha2_get_params
func gofips_sha2_get_params(size, block C.int, params *C.OSSL_PARAM) C.int {
	return opGuard(func() C.int { return digestParams(params, uint64(size), uint64(block)) })
}
