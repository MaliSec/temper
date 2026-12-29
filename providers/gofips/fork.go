package main

// Saving the provider's objects before a fork() and rebuilding them in the
// child's copy of the library (fork.c).
//
// Carried over: keys, digests in progress, and signature, key-exchange, KEM
// and MAC contexts. A cipher context comes back without its key: parent and
// child would otherwise encrypt under the same key and counter. A MAC in
// progress and a KDF context are not carried over; using one fails. If the
// parent went on working after the save, only the keys are carried over.

// #cgo LDFLAGS: -Wl,--wrap=crosscall2 -Wl,--wrap=pthread_create
// #include <stdint.h>
// #include <stdlib.h>
import "C"

import (
	cryptoc "crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha1"
	"encoding"
	"encoding/binary"
	"errors"
	"hash"
	"math/big"
	"os"
	"slices"
	"unsafe"
)

type forkKind = uint64

const (
	forkEnd forkKind = iota
	forkKey
	forkSHA1
	forkSHA2
	forkSHA3
	forkCSHAKE
	forkHMAC
	forkHMACKey
	forkHMACSig
	forkECDH
	forkECDSA
	forkEdDSA
	forkRSASig
	forkOAEP
	forkKEM
	forkGCM
	forkAESMode
)

const (
	forkECKey = iota
	forkEdKey
	forkRSAKey
	forkKEMKey
)

var errForkState = errors.New("gofips: bad fork state")

// provCtxInherited are the provider contexts for OpenSSL 3 that earlier
// copies handed out.
var provCtxInherited []uint64

// ---- writer ----

type forkWriter struct {
	b    []byte
	refs map[any]uint64 // keys already written, by pointer
}

// add appends b and wipes the old buffer when it moves.
func (w *forkWriter) add(b []byte) {
	if len(w.b)+len(b) > cap(w.b) {
		n := make([]byte, len(w.b), 2*cap(w.b)+len(b)+4096)
		copy(n, w.b)
		clear(w.b)
		w.b = n
	}
	w.b = append(w.b, b...)
}

func (w *forkWriter) num(v uint64) {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	w.add(b[:])
}

func (w *forkWriter) int(v int) { w.num(uint64(int64(v))) }

func (w *forkWriter) bool(v bool) {
	if v {
		w.num(1)
	} else {
		w.num(0)
	}
}

// bytes keeps nil apart from empty.
func (w *forkWriter) bytes(b []byte) {
	if b == nil {
		w.num(0)
		return
	}
	w.num(uint64(len(b)) + 1)
	w.add(b)
}

func (w *forkWriter) secretBN(v *big.Int) {
	b := v.Bytes()
	w.bytes(b)
	clear(b)
}

func (w *forkWriter) marshal(v any) {
	b, err := v.(encoding.BinaryMarshaler).MarshalBinary()
	if err != nil {
		panic(err)
	}
	w.bytes(b)
	clear(b)
}

func (w *forkWriter) hash(h hash.Hash) {
	if h == nil {
		w.num(0)
		return
	}
	id := hashID(h)
	if id == 0 {
		panic(errForkState)
	}
	w.num(uint64(id))
	w.marshal(h)
}

// key writes a key once; later uses refer to it, so contexts that share a
// key share it in the child too.
func (w *forkWriter) key(k any) {
	switch k := k.(type) {
	case *ecKey:
		if k == nil {
			w.num(0)
			return
		}
	case *edKey:
		if k == nil {
			w.num(0)
			return
		}
	case *rsaKey:
		if k == nil {
			w.num(0)
			return
		}
	case *kemKey:
		if k == nil {
			w.num(0)
			return
		}
	}
	if ref := w.refs[k]; ref != 0 {
		w.num(ref)
		return
	}
	ref := uint64(len(w.refs) + 1)
	w.refs[k] = ref
	w.num(ref)
	switch k := k.(type) {
	case *ecKey:
		w.num(forkECKey)
		name := ""
		if k.curve != nil {
			name = k.curve.name
		}
		w.bytes([]byte(name))
		w.bytes(k.priv)
		w.bytes(k.pubX)
		w.bytes(k.pubY)
		w.bool(k.hasPriv)
	case *edKey:
		w.num(forkEdKey)
		priv, pub := k.get()
		w.bytes(priv)
		w.bytes(pub)
	case *rsaKey:
		w.num(forkRSAKey)
		w.bool(k.pss)
		w.bool(k.n != nil)
		if k.n == nil {
			return
		}
		w.bytes(k.n.Bytes())
		w.int(k.e)
		w.bool(k.priv != nil)
		if k.priv != nil {
			w.secretBN(k.priv.D)
			w.secretBN(k.priv.Primes[0])
			w.secretBN(k.priv.Primes[1])
		}
	case *kemKey:
		w.num(forkKEMKey)
		w.int(slices.Index(kemAlgs, k.alg))
		m := k.get()
		w.bool(m.ek != nil)
		if m.ek == nil {
			return
		}
		w.bytes(m.ek.Bytes())
		w.bool(m.dk != nil)
		if m.dk != nil {
			seed := m.dk.Bytes()
			w.bytes(seed)
			clear(seed)
		}
		w.bool(m.ecPub != nil)
		if m.ecPub != nil {
			w.bytes(m.ecPub.Bytes())
		}
		w.bool(m.ecPriv != nil)
		if m.ecPriv != nil {
			b := m.ecPriv.Bytes()
			w.bytes(b)
			clear(b)
		}
	default:
		panic(errForkState)
	}
}

// object writes one registry entry, or nothing if it cannot be carried over.
func (w *forkWriter) object(id uint64, v any) {
	start, refs := len(w.b), uint64(len(w.refs))
	defer func() {
		if recover() == nil {
			return
		}
		clear(w.b[start:])
		w.b = w.b[:start]
		for k, ref := range w.refs {
			if ref > refs {
				delete(w.refs, k)
			}
		}
	}()
	head := func(kind forkKind) { w.num(kind); w.num(id) }
	switch c := v.(type) {
	case *ecKey, *edKey, *rsaKey, *kemKey:
		head(forkKey)
		w.key(c)
	case *sha1Ctx:
		withLock(&c.mu, func() { head(forkSHA1); w.hash(c.h) })
	case *sha2Ctx:
		withLock(&c.mu, func() { head(forkSHA2); w.hash(c.h) })
	case *sha3Ctx:
		withLock(&c.mu, func() {
			head(forkSHA3)
			w.int(c.variant)
			w.bool(c.xof)
			w.int(c.xoflen)
			w.bool(c.squeeze)
			if c.xof {
				w.marshal(c.x)
			} else {
				w.marshal(c.h)
			}
		})
	case *cshakeCtx:
		withLock(&c.mu, func() {
			head(forkCSHAKE)
			w.int(c.variant)
			w.bytes([]byte(c.n))
			w.bytes([]byte(c.s))
			w.int(c.xoflen)
			w.bool(c.done)
			w.bool(c.x != nil)
			if c.x != nil {
				w.marshal(c.x)
			}
		})
	case *hmacCtx:
		withLock(&c.mu, func() {
			head(forkHMAC)
			w.num(uint64(c.digest))
			w.num(uint64(c.hDig))
			w.bytes(c.key)
			w.bool(c.h != nil && c.writes == 0)
		})
	case *hmacKey:
		withLock(&c.mu, func() { head(forkHMACKey); w.bytes(c.key) })
	case *hmacSigCtx:
		withLock(&c.mu, func() {
			head(forkHMACSig)
			w.bytes(c.key)
			w.num(uint64(c.digest))
			w.bytes(c.buf)
		})
	case *ecdhCtx:
		withLock(&c.mu, func() { head(forkECDH); w.key(c.key); w.key(c.peer) })
	case *sigCtx:
		withLock(&c.mu, func() {
			head(forkECDSA)
			w.key(c.key)
			w.num(uint64(c.md))
			w.num(c.nonce)
			w.hash(c.h)
		})
	case *edSigCtx:
		st := c.state()
		head(forkEdDSA)
		w.key(st.key)
		w.bool(st.ph)
		w.bytes([]byte(st.context))
		w.bool(st.preset)
		w.bool(st.prehashed)
	case *rsaSigCtx:
		withLock(&c.mu, func() {
			head(forkRSASig)
			w.key(c.key)
			w.num(uint64(c.md))
			w.num(uint64(c.mgf1))
			w.int(c.pad)
			w.int(c.salt)
			w.bool(c.sign)
			w.hash(c.h)
		})
	case *rsaOAEPCtx:
		withLock(&c.mu, func() {
			head(forkOAEP)
			w.key(c.key)
			w.bool(c.decrypt)
			w.int(c.pad)
			w.num(uint64(c.md))
			w.num(uint64(c.mgf1))
			w.bytes(c.label)
		})
	case *kemCtx:
		withLock(&c.mu, func() { head(forkKEM); w.key(c.key); w.bool(c.decap) })
	case *gcmCtx:
		withLock(&c.mu, func() { head(forkGCM); w.int(c.algKeyLen) })
	case *aesModeCtx:
		withLock(&c.mu, func() { head(forkAESMode); w.bool(c.ctr); w.int(c.keyLen); w.bool(c.noPad) })
	}
}

//export gofips_fork_save
func gofips_fork_save(n *C.size_t) *C.uchar {
	w := &forkWriter{refs: map[any]uint64{}}
	defer func() { clear(w.b) }()

	w.bytes([]byte(os.Getenv("GODEBUG")))
	ctxs := append(slices.Clone(provCtxInherited), uint64(uintptr(unsafe.Pointer(&provCtx3))))
	w.int(len(ctxs))
	for _, p := range ctxs {
		w.num(p)
	}

	randRegMu.Lock()
	w.num(randNextID)
	w.int(len(randContexts))
	for id := range randContexts {
		w.num(id)
	}
	randRegMu.Unlock()

	type entry struct {
		id uint64
		v  any
	}
	var all []entry
	for i := range regShared {
		b := &regShared[i]
		b.mu.RLock()
		for id, v := range b.entries {
			all = append(all, entry{id, v})
		}
		b.mu.RUnlock()
	}
	w.num(regLastID.Load())
	for _, e := range all {
		w.object(e.id, e.v)
	}
	w.num(forkEnd)

	p := C.malloc(C.size_t(len(w.b)))
	if p == nil {
		*n = 0
		return nil
	}
	copy(unsafe.Slice((*byte)(p), len(w.b)), w.b)
	*n = C.size_t(len(w.b))
	return (*C.uchar)(p)
}

// ---- reader ----

// forkReader panics on bad input; gofips_fork_restore recovers.
type forkReader struct {
	b    []byte
	keys []any
}

func (r *forkReader) take(n uint64) []byte {
	if n > uint64(len(r.b)) {
		panic(errForkState)
	}
	b := r.b[:n]
	r.b = r.b[n:]
	return b
}

func (r *forkReader) num() uint64 { return binary.LittleEndian.Uint64(r.take(8)) }
func (r *forkReader) int() int    { return int(int64(r.num())) }
func (r *forkReader) bool() bool  { return r.num() != 0 }

func (r *forkReader) bytes() []byte {
	n := r.num()
	if n == 0 {
		return nil
	}
	return append([]byte{}, r.take(n-1)...)
}

func (r *forkReader) bn() *big.Int {
	b := r.bytes()
	defer clear(b)
	return new(big.Int).SetBytes(b)
}

func (r *forkReader) md() cryptoc.Hash { return cryptoc.Hash(r.num()) }

func (r *forkReader) unmarshal(v any) {
	b := r.bytes()
	defer clear(b)
	if err := v.(encoding.BinaryUnmarshaler).UnmarshalBinary(b); err != nil {
		panic(err)
	}
}

func (r *forkReader) hash() hash.Hash {
	id := r.md()
	if id == 0 {
		return nil
	}
	h := hmacHashNew(id)
	if id == cryptoc.SHA1 {
		h = sha1.New()
	}
	if h == nil {
		panic(errForkState)
	}
	r.unmarshal(h)
	return h
}

func (r *forkReader) key() any {
	ref := r.num()
	switch {
	case ref == 0:
		return nil
	case ref <= uint64(len(r.keys)):
		return r.keys[ref-1]
	case ref != uint64(len(r.keys)+1):
		panic(errForkState)
	}
	k := r.newKey()
	r.keys = append(r.keys, k)
	return k
}

func (r *forkReader) newKey() any {
	switch r.num() {
	case forkECKey:
		return &ecKey{curve: curveByName(string(r.bytes())), priv: r.bytes(), pubX: r.bytes(), pubY: r.bytes(), hasPriv: r.bool()}
	case forkEdKey:
		return &edKey{priv: ed25519.PrivateKey(r.bytes()), pub: ed25519.PublicKey(r.bytes())}
	case forkRSAKey:
		k := &rsaKey{pss: r.bool()}
		if !r.bool() {
			return k
		}
		k.n, k.e = r.bn(), r.int()
		if r.bool() {
			v := []*big.Int{r.bn(), r.bn(), r.bn(), nil, nil, nil}
			k.priv = rsaPrivate(k, v)
			wipeBNs(v)
			if k.priv == nil {
				panic(errForkState)
			}
		}
		return k
	case forkKEMKey:
		k := &kemKey{alg: kemAlgs[r.int()]}
		if !r.bool() {
			return k
		}
		ek, err := k.alg.newEK(r.bytes())
		m := kemMaterial{ek: ek}
		if err == nil && r.bool() {
			seed := r.bytes()
			m.dk, m.ek, err = k.alg.fromSeed(seed)
			clear(seed)
		}
		if err == nil && r.bool() {
			m.ecPub, err = k.alg.curve.ecdh.NewPublicKey(r.bytes())
		}
		if err == nil && r.bool() {
			b := r.bytes()
			var p *ecdh.PrivateKey
			p, err = k.alg.curve.ecdh.NewPrivateKey(b)
			m.ecPriv = p
			clear(b)
		}
		if err != nil {
			panic(err)
		}
		k.m = m
		return k
	}
	panic(errForkState)
}

func (r *forkReader) object(kind forkKind) any {
	switch kind {
	case forkKey:
		return r.key()
	case forkSHA1:
		return &sha1Ctx{h: r.hash()}
	case forkSHA2:
		return &sha2Ctx{h: r.hash()}
	case forkSHA3:
		c := &sha3Ctx{variant: r.int(), xof: r.bool()}
		c.reset()
		c.xoflen, c.squeeze = r.int(), r.bool()
		if c.xof {
			r.unmarshal(c.x)
		} else {
			r.unmarshal(c.h)
		}
		return c
	case forkCSHAKE:
		c := &cshakeCtx{variant: r.int(), n: string(r.bytes()), s: string(r.bytes()), xoflen: r.int(), done: r.bool()}
		if r.bool() {
			r.unmarshal(c.shake())
		}
		return c
	case forkHMAC:
		c := &hmacCtx{}
		digest, keyed := r.md(), r.md()
		c.key = r.bytes()
		if r.bool() {
			c.digest = keyed
			c.rekey()
		}
		c.digest = digest
		return c
	case forkHMACKey:
		return &hmacKey{key: r.bytes()}
	case forkHMACSig:
		return &hmacSigCtx{key: r.bytes(), digest: r.md(), buf: r.bytes()}
	case forkECDH:
		c := &ecdhCtx{}
		c.key, _ = r.key().(*ecKey)
		c.peer, _ = r.key().(*ecKey)
		return c
	case forkECDSA:
		c := &sigCtx{}
		c.key, _ = r.key().(*ecKey)
		c.md, c.nonce, c.h = r.md(), r.num(), r.hash()
		return c
	case forkEdDSA:
		c := &edSigCtx{}
		c.st.key, _ = r.key().(*edKey)
		c.st.ph, c.st.context, c.st.preset, c.st.prehashed = r.bool(), string(r.bytes()), r.bool(), r.bool()
		return c
	case forkRSASig:
		c := &rsaSigCtx{}
		c.key, _ = r.key().(*rsaKey)
		c.md, c.mgf1, c.pad, c.salt, c.sign, c.h = r.md(), r.md(), r.int(), r.int(), r.bool(), r.hash()
		return c
	case forkOAEP:
		c := &rsaOAEPCtx{}
		c.key, _ = r.key().(*rsaKey)
		c.decrypt = r.bool()
		c.oaepSettings = oaepSettings{pad: r.int(), md: r.md(), mgf1: r.md(), label: r.bytes()}
		return c
	case forkKEM:
		c := &kemCtx{}
		c.key, _ = r.key().(*kemKey)
		c.decap = r.bool()
		return c
	case forkGCM:
		return &gcmCtx{ivLen: gcmNonceSize, algKeyLen: r.int()}
	case forkAESMode:
		return &aesModeCtx{ctr: r.bool(), keyLen: r.int(), noPad: r.bool()}
	}
	panic(errForkState)
}

//export gofips_fork_restore
func gofips_fork_restore(p *C.uchar, n C.size_t, stale C.int) (rc C.int) {
	defer func() {
		if e := recover(); e != nil {
			dbg("fork restore: %v", e)
			rc = 0
		}
	}()
	if p == nil || !fipsModeOn() || preemptsBySignal() {
		return 0
	}
	r := &forkReader{b: unsafe.Slice((*byte)(unsafe.Pointer(p)), int(n))}
	// A host may have overwritten its environment block, as PostgreSQL does
	// for its process titles. A stricter mode must not be lost with it.
	if want := godebugFIPS(string(r.bytes())); want == "only" && godebugFIPS(os.Getenv("GODEBUG")) != "only" {
		return 0
	}
	for range r.int() {
		provCtxInherited = append(provCtxInherited, r.num())
	}
	randNextID = r.num()
	for range r.int() {
		randContexts[r.num()] = &randCtx{}
	}
	last := r.num()
	for {
		kind := r.num()
		if kind == forkEnd {
			break
		}
		id := r.num()
		v := r.object(kind)
		// A digest, for one, may have had more input since: its result
		// would be wrong. Without its entry, using it fails.
		if stale != 0 && kind != forkKey && kind != forkHMACKey && kind != forkGCM {
			continue
		}
		b := &regShared[id%regShards]
		if b.entries == nil {
			b.entries = map[uint64]interface{}{}
		}
		b.entries[id] = v
	}
	// Clear of the handles the parent gave out after the save, if any.
	randNextID += 1 << 32
	regLastID.Store(last + 1<<32)
	return 1
}
