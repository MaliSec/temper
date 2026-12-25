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
// It uses scratch for the result when there is room.
func (r *randomGCM) seal(scratch, plaintext, aad []byte) (nonce, sealed []byte, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seals >= gcmMaxRandomSeals {
		return nil, nil, errGCMLimit
	}
	r.seals++
	out := r.aead.Seal(scratch[:0], nil, plaintext, aad)
	return append([]byte(nil), out[:gcmNonceSize]...), out[gcmNonceSize:], nil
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

// gcmOpen verifies the tag, then writes the plaintext to dst; a nil dst only
// verifies.
func gcmOpen(block cipher.Block, dst, nonce, ciphertext, tag, aad []byte) error {
	if len(nonce) != gcmNonceSize {
		return errTLS13NonceSize
	}
	if len(tag) < gcmMinTag || len(tag) > gcmTagSize {
		return errGCMTag
	}
	s := getScratch(gcmNonceSize + len(ciphertext) + len(tag))
	defer s.put()
	in := append(append(append(s.b[:0], nonce...), ciphertext...), tag...)
	if len(tag) == gcmTagSize {
		// Its Open takes any nonce, as a prefix of the ciphertext, and
		// works in GODEBUG=fips140=only, where cipher.NewGCM does not.
		a, err := cipher.NewGCMWithRandomNonce(block)
		if err != nil {
			return err
		}
		if dst == nil {
			dst = in
		}
		_, err = a.Open(dst[:0], nil, in, aad)
		return err
	}
	// Go refuses this constructor in GODEBUG=fips140=only, so shorter tags
	// verify only in GODEBUG=fips140=on.
	a, err := cipher.NewGCMWithTagSize(block, len(tag))
	if err != nil {
		return err
	}
	in = in[gcmNonceSize:]
	if dst == nil {
		dst = in
	}
	_, err = a.Open(dst[:0], nonce, in, aad)
	return err
}

// gcmKeystream is the CTR stream GCM encrypts data with: the counter block
// nonce || 2 (SP 800-38D section 7.1; the counter 1 block masks the tag).
func gcmKeystream(block cipher.Block, nonce []byte) *ctrStream {
	return newCTRStream(block, append(append(make([]byte, 0, aesBlock), nonce...), 0, 0, 0, 2))
}

// seal encrypts one message under ctx's nonce, or under a nonce the module
// generates when the caller never set one. It writes the ciphertext to dst,
// which may be the plaintext, and keeps the tag. Called with ctx.mu held.
func (ctx *gcmCtx) seal(dst, plaintext []byte) error {
	s := getScratch(gcmNonceSize + len(plaintext) + gcmTagSize)
	defer s.put()
	var sealed []byte
	var err error
	if ctx.nonce != nil {
		if ctx.algKeyLen == 24 {
			return errTLS13Nonce // no protocol nonce for AES-192
		}
		if sealed, err = ctx.aead.SealTo(s.b, ctx.nonce, plaintext, ctx.aad); err != nil {
			return err
		}
	} else {
		if ctx.callerIV || ctx.tls12 != nil {
			return errTLS13Nonce
		}
		random, err := ctx.aead.randomNonces()
		if err != nil {
			return err
		}
		if ctx.nonce, sealed, err = random.seal(s.b, plaintext, ctx.aad); err != nil {
			return err
		}
		ctx.generatedIV = true
	}
	copy(dst, sealed[:len(plaintext)])
	ctx.tag = append([]byte(nil), sealed[len(plaintext):]...)
	return nil
}

// open verifies one message and decrypts it to dst, which may be the
// ciphertext; a nil dst only verifies. TLS records go through the module's
// TLS 1.3 GCM; a nonce outside its record sequence, or a short tag, goes
// through general GCM decryption. Called with ctx.mu held.
func (ctx *gcmCtx) open(dst, ciphertext []byte) error {
	if len(ctx.tagIn) == gcmTagSize {
		err := ctx.openRecord(dst, ciphertext)
		if !errors.Is(err, errTLS13Nonce) {
			return err
		}
	}
	if ctx.tls12 != nil {
		return errTLS13Broken
	}
	block, err := aes.NewCipher(ctx.key12)
	if err != nil {
		return err
	}
	return gcmOpen(block, dst, ctx.nonce, ciphertext, ctx.tagIn, ctx.aad)
}

func (ctx *gcmCtx) openRecord(dst, ciphertext []byte) error {
	s := getScratch(len(ciphertext) + gcmTagSize)
	defer s.put()
	in := append(append(s.b[:0], ciphertext...), ctx.tagIn...)
	if dst == nil {
		dst = in
	}
	_, err := ctx.aead.OpenTo(dst[:0], ctx.nonce, in, ctx.aad)
	return err
}

// decryptStream decrypts data that arrives before the tag. As with every
// OpenSSL provider, the plaintext is unverified until final succeeds: the
// caller must discard it if final fails.
func (ctx *gcmCtx) decryptStream(dst, ciphertext []byte) error {
	if ctx.stream == nil {
		block, err := aes.NewCipher(ctx.key12)
		if err != nil {
			return err
		}
		ctx.stream = gcmKeystream(block, ctx.nonce)
	}
	if uint64(len(ctx.buf))+uint64(len(ciphertext)) > gcmMaxData {
		return errGCMLimit
	}
	ctx.buf = append(ctx.buf, ciphertext...)
	ctx.stream.xor(dst[:len(ciphertext)], ctx.buf[len(ctx.buf)-len(ciphertext):])
	return nil
}
