package main

// AES-GCM outside TLS records, on the module's approved services:
//
//   - Encryption with a nonce the module generates (SP 5247 section 2.7,
//     SealWithRandomNonce). An encryption ctx that was never given an IV
//     uses it, and the caller reads the nonce back with
//     EVP_CIPHER_CTX_get_updated_iv, as with the default provider.
//   - Decryption, for any 96-bit nonce and a tag of 96 to 128 bits. A nonce
//     rule applies only to encryption.

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"sync"
)

const (
	gcmNonceSize = 12
	gcmTagSize   = 16
	gcmMinTag    = 12
	// SP 800-38D section 8.3: at most 2^32 encryptions per key with random
	// nonces.
	gcmMaxRandomSeals = 1 << 32
	// SP 800-38D section 5.2.1.1: 2^39-256 bits of data per nonce.
	gcmMaxData = (1<<32 - 2) * aesBlock
)

var (
	errGCMTag   = errors.New("gofips: GCM tag must be 12 to 16 bytes")
	errGCMLimit = errors.New("gofips: GCM key reached the limit for random nonces")
)

// randomGCM seals under nonces the module generates. Copies of a ctx share
// it through their tls13GCM, so the count covers all of them.
type randomGCM struct {
	mu    sync.Mutex
	aead  cipher.AEAD
	seals uint64
}

func newRandomGCM(block cipher.Block) (*randomGCM, error) {
	a, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	return &randomGCM{aead: a}, nil
}

// seal returns the generated nonce, and the ciphertext followed by its tag.
func (r *randomGCM) seal(plaintext, aad []byte) (nonce, sealed []byte, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seals >= gcmMaxRandomSeals {
		return nil, nil, errGCMLimit
	}
	r.seals++
	out := r.aead.Seal(nil, nil, plaintext, aad)
	return out[:gcmNonceSize:gcmNonceSize], out[gcmNonceSize:], nil
}

// randomNonces switches the key to generated nonces. One key takes one kind
// of nonce: it fails once a record was sealed under the key, and records
// are refused afterwards.
func (t *tls13GCM) randomNonces() (*randomGCM, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.random != nil {
		return t.random, nil
	}
	if t.aead != nil || t.retired || t.broken {
		return nil, errTLS13Broken
	}
	block, err := aes.NewCipher(t.key)
	if err != nil {
		return nil, err
	}
	r, err := newRandomGCM(block)
	if err != nil {
		return nil, err
	}
	clear(t.key)
	t.key, t.random, t.retired = nil, r, true
	return r, nil
}

// gcmOpen verifies the tag, then returns the plaintext.
func gcmOpen(block cipher.Block, nonce, ciphertext, tag, aad []byte) ([]byte, error) {
	if len(nonce) != gcmNonceSize {
		return nil, errTLS13NonceSize
	}
	if len(tag) < gcmMinTag || len(tag) > gcmTagSize {
		return nil, errGCMTag
	}
	if len(tag) == gcmTagSize {
		// Its Open takes any nonce, as a prefix of the ciphertext, and
		// works in GODEBUG=fips140=only, where cipher.NewGCM does not.
		a, err := cipher.NewGCMWithRandomNonce(block)
		if err != nil {
			return nil, err
		}
		in := make([]byte, 0, gcmNonceSize+len(ciphertext)+gcmTagSize)
		in = append(append(append(in, nonce...), ciphertext...), tag...)
		return a.Open(nil, nil, in, aad)
	}
	// Go refuses this constructor in GODEBUG=fips140=only, so shorter tags
	// verify only in GODEBUG=fips140=on.
	a, err := cipher.NewGCMWithTagSize(block, len(tag))
	if err != nil {
		return nil, err
	}
	in := append(append(make([]byte, 0, len(ciphertext)+len(tag)), ciphertext...), tag...)
	return a.Open(nil, nonce, in, aad)
}

// gcmKeystream is the CTR stream GCM encrypts data with: the counter block
// nonce || 2 (SP 800-38D section 7.1; the counter 1 block masks the tag).
func gcmKeystream(block cipher.Block, nonce []byte) *ctrStream {
	return newCTRStream(block, append(append(make([]byte, 0, aesBlock), nonce...), 0, 0, 0, 2))
}

// seal encrypts one message under ctx's nonce, or under a nonce the module
// generates when the caller never set one. Called with ctx.mu held.
func (ctx *gcmCtx) seal(plaintext []byte) ([]byte, error) {
	if ctx.nonce != nil {
		if ctx.algKeyLen == 24 {
			return nil, errTLS13Nonce // no protocol nonce for AES-192
		}
		return ctx.aead.Seal(ctx.nonce, plaintext, ctx.aad)
	}
	if ctx.callerIV || ctx.tls12 != nil {
		return nil, errTLS13Nonce
	}
	random, err := ctx.aead.randomNonces()
	if err != nil {
		return nil, err
	}
	nonce, sealed, err := random.seal(plaintext, ctx.aad)
	if err != nil {
		return nil, err
	}
	ctx.nonce, ctx.generatedIV = nonce, true
	return sealed, nil
}

// open verifies and decrypts one message. TLS records go through the
// module's TLS 1.3 GCM; a nonce outside its record sequence, or a short
// tag, goes through general GCM decryption. Called with ctx.mu held.
func (ctx *gcmCtx) open(ciphertext []byte) ([]byte, error) {
	if len(ctx.tagIn) == gcmTagSize {
		in := append(append(make([]byte, 0, len(ciphertext)+gcmTagSize), ciphertext...), ctx.tagIn...)
		pt, err := ctx.aead.Open(ctx.nonce, in, ctx.aad)
		if !errors.Is(err, errTLS13Nonce) {
			return pt, err
		}
	}
	if ctx.tls12 != nil {
		return nil, errTLS13Broken
	}
	block, err := aes.NewCipher(ctx.key12)
	if err != nil {
		return nil, err
	}
	return gcmOpen(block, ctx.nonce, ciphertext, ctx.tagIn, ctx.aad)
}

// decryptStream decrypts data that arrives before the tag. As with every
// OpenSSL provider, the plaintext is unverified until final succeeds: the
// caller must discard it if final fails.
func (ctx *gcmCtx) decryptStream(ciphertext []byte) ([]byte, error) {
	if ctx.stream == nil {
		block, err := aes.NewCipher(ctx.key12)
		if err != nil {
			return nil, err
		}
		ctx.stream = gcmKeystream(block, ctx.nonce)
	}
	if uint64(len(ctx.buf))+uint64(len(ciphertext)) > gcmMaxData {
		return nil, errGCMLimit
	}
	ctx.buf = append(ctx.buf, ciphertext...)
	pt := make([]byte, len(ciphertext))
	ctx.stream.xor(pt, ciphertext)
	return pt, nil
}
