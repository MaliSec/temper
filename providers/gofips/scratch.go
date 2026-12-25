package main

import (
	"sync"
	"unsafe"
)

// scratch is a reusable buffer for GCM, whose Go interface wants the tag next
// to the data. put wipes it.
type scratch struct{ b []byte }

const scratchMax = 1 << 20 // larger buffers are not kept

var scratchPool = sync.Pool{New: func() any { return new(scratch) }}

// getScratch returns a buffer of n bytes.
func getScratch(n int) *scratch {
	s := scratchPool.Get().(*scratch)
	if cap(s.b) < n {
		s.b = make([]byte, max(n, 4096))
	}
	s.b = s.b[:n]
	return s
}

func (s *scratch) put() {
	clear(s.b)
	if cap(s.b) <= scratchMax {
		scratchPool.Put(s)
	}
}

func overlap(a, b []byte) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	a0, b0 := uintptr(unsafe.Pointer(&a[0])), uintptr(unsafe.Pointer(&b[0]))
	return a0 < b0+uintptr(len(b)) && b0 < a0+uintptr(len(a))
}

// inPlace reports whether a cipher can write dst straight from src: the two
// are the same buffer or have no byte in common.
func inPlace(dst, src []byte) bool {
	return !overlap(dst, src) || &dst[0] == &src[0]
}
