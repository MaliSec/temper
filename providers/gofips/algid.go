package main

// algid.go: the DER AlgorithmIdentifier of each signature served, which
// libcrypto reads to sign certificates, requests and CRLs. Encoding only.

// #include <openssl/core_dispatch.h>
import "C"

import (
	cryptoc "crypto"
	"crypto/rsa"
)

// setOctetString is setOctet for a parameter that must be an octet string.
func setOctetString(p *C.OSSL_PARAM, val []byte) bool {
	return p.data_type == C.OSSL_PARAM_OCTET_STRING && setOctet(p, val)
}

// shaArc is the last OID arc of the hash under 2.16.840.1.101.3.4.2, or 0.
func shaArc(md cryptoc.Hash) byte {
	switch md {
	case cryptoc.SHA256:
		return 1
	case cryptoc.SHA384:
		return 2
	case cryptoc.SHA512:
		return 3
	}
	return 0
}

func derTLV(tag byte, parts ...[]byte) []byte {
	out := []byte{tag, 0} // every length here is under 128
	for _, p := range parts {
		out = append(out, p...)
	}
	out[1] = byte(len(out) - 2)
	return out
}

var derNull = []byte{5, 0}

// ecdsaAlgorithmID is ecdsa-with-SHA2 (RFC 5758) or id-ecdsa-with-sha3 (NIST),
// without parameters. SHA-512/224 and SHA-512/256 have no identifier.
func ecdsaAlgorithmID(md cryptoc.Hash) []byte {
	sha2 := []byte{0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3}
	sha3 := []byte{0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3}
	var oid []byte
	switch md {
	case cryptoc.SHA224:
		oid = append(sha2, 1)
	case cryptoc.SHA256:
		oid = append(sha2, 2)
	case cryptoc.SHA384:
		oid = append(sha2, 3)
	case cryptoc.SHA512:
		oid = append(sha2, 4)
	case cryptoc.SHA3_224:
		oid = append(sha3, 9)
	case cryptoc.SHA3_256:
		oid = append(sha3, 10)
	case cryptoc.SHA3_384:
		oid = append(sha3, 11)
	case cryptoc.SHA3_512:
		oid = append(sha3, 12)
	default:
		return nil
	}
	return derTLV(0x30, derTLV(6, oid))
}

// ed25519AlgorithmID is id-Ed25519 (RFC 8410), without parameters.
var ed25519AlgorithmID = derTLV(0x30, derTLV(6, []byte{0x2b, 0x65, 0x70}))

// rsaAlgorithmID is sha2WithRSAEncryption, or RSASSA-PSS with its parameters
// if pss is set (RFC 4055).
func rsaAlgorithmID(md cryptoc.Hash, pss *rsa.PSSOptions) []byte {
	arc := shaArc(md)
	if md == cryptoc.SHA224 {
		arc = 4 // RSA only: ECDSA's arcs are in another order
	}
	if arc == 0 {
		return nil
	}
	pkcs1 := func(arc byte) []byte {
		return derTLV(6, []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, arc})
	}
	if pss == nil {
		return derTLV(0x30, pkcs1(arc+10), derNull)
	}
	salt := pss.SaltLength
	if salt == rsa.PSSSaltLengthEqualsHash {
		salt = md.Size()
	}
	hash := derTLV(0x30, derTLV(6, []byte{0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, arc}), derNull)
	var saltLen []byte
	if salt != 20 { // the default, which DER leaves out
		saltLen = derTLV(0xa2, derTLV(2, []byte{byte(salt)}))
	}
	return derTLV(0x30, pkcs1(10), derTLV(0x30,
		derTLV(0xa0, hash),
		derTLV(0xa1, derTLV(0x30, pkcs1(8), hash)),
		saltLen))
}
