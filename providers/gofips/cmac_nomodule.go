//go:build !fips140v1.0

package main

// Built without the validated module: the provider refuses to load, and
// CMAC and KBKDF have nothing to call.

type moduleCMAC struct{}

func newModuleCMAC([]byte) (*moduleCMAC, error) { return nil, errNoModuleCMAC }

func (*moduleCMAC) mac([]byte) [16]byte { panic(errNoModuleCMAC) }

func moduleCounterKDF([]byte, byte, [12]byte) ([32]byte, error) {
	return [32]byte{}, errNoModuleCMAC
}
