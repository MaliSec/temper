package main

import "testing"

func TestForkEmptyPSSKey(t *testing.T) {
	w := &forkWriter{refs: map[any]uint64{}}
	w.key(&rsaKey{pss: true})
	k, _ := (&forkReader{b: w.b}).key().(*rsaKey)
	if k == nil || !k.pss {
		t.Fatal("an empty RSA-PSS key lost its restriction")
	}
}
