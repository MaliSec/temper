---
last_updated: 2026-12-23
---

# 03 Cryptographic service map

Each row is an entry in the algorithm tables of `providers/gofips/dispatch.c`
(E-24). Each operation forwards to Go's standard library: in a
`GOFIPS140=v1.0.0` build with `GODEBUG=fips140=on`, inside the Go
module. The third column cites the approved service (SP Table 12) or
algorithm (SP Table 6, A6650/A8668) covering the Go implementation. Adapter
framing (PKCS#7 padding, RFC 8446 labels, ScalarBaseMult checks) is
not a service row (page 01). RAND: page 11.

## Approved-mode operations

Each row names the CMVP #5247 service executed in approved mode.
Every row carries `fips=yes` except SHA-1, which has its own section, as
does AES-GCM. A consumer can therefore set `fips=yes` as its default
property query (E-47). Being fetchable does not make a row an approved
service; the citation is the Go implementation's.

`testdata/approved-algorithms.txt` lists every algorithm in SP Table 6 and
says how gofips serves it or why it does not. CI fails when the list and
the provider disagree (E-47).

| Provider algorithm | Go implementation | CMVP #5247 service or algorithm | Evidence |
|---|---|---|---|
| SHA2-256 | crypto/sha256 | Message Digest; SHA2-256 (A6650, A8668) | E-01, E-03 |
| SHA2-224, SHA2-512/224, SHA2-512/256 | crypto/sha256, crypto/sha512 | Message Digest; the same names (A6650, A8668). RSA signatures take only SHA2-224 of these; TLS1-PRF and TLS13-KDF take none. | E-47 |
| SHA2-384 | crypto/sha512 (384) | Message Digest; SHA2-384 | E-03 |
| SHA2-512 | crypto/sha512 | Message Digest; SHA2-512 | E-03 |
| SHA3-224, SHA3-256, SHA3-384, SHA3-512 | crypto/sha3 | Message Digest; SHA3, FIPS 202 (A6650, A8668) | E-39 |
| cSHAKE-128, cSHAKE-256 | crypto/sha3 NewCSHAKE128, NewCSHAKE256 | Extendable-Output Function; cSHAKE, SP 800-185 (A6650, A8668), under OpenSSL 4.0's names and parameters. Output of 2 to 8192 bytes, the lengths CAVP tested; 32 or 64 by default. | E-50 |
| SHAKE-128, SHAKE-256 | crypto/sha3 | Extendable-Output Function; SHAKE, FIPS 202 (A6650, A8668). The caller must set the output length, or squeeze the output in parts (OpenSSL 3.3 and later); there is no default length. | E-39, E-49 |
| AES-128/192/256-CBC | crypto/cipher `NewCBCEncrypter`, `NewCBCDecrypter` over crypto/aes: for the module's AES, both run the module's own CBC (`crypto/internal/fips140/aes`) | Encryption and decryption; AES-CBC, SP 800-38A (A6650, A8668). PKCS#7 padding, on by default as in OpenSSL, is the adapter's. OpenSSL and Node encrypt TLS session tickets with it. | E-20, E-47 |
| AES-128/192/256-CTR | crypto/cipher `NewCTR` over crypto/aes: the module's own CTR | Encryption and decryption; AES-CTR, SP 800-38A (A6650, A8668). The caller must not repeat a counter block under a key. | E-47 |
| CTR-DRBG | crypto/rand | Random Number Generation; Counter DRBG, SP 800-90A (page 11) | E-10, E-47 |
| HMAC | crypto/hmac | Message Authentication; HMAC-SHA2 and HMAC-SHA3, FIPS 198-1 (A6650, A8668), with SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224, SHA-512/256 or SHA-3; 112-bit key floor | E-03, E-39, E-50 |
| CMAC | the module's `gcm.NewCMAC` and `CMAC.MAC`, by linkname (`cmac_module.go`) | Message Authentication; AES-CMAC, SP 800-38B (A6650, A8668). Limited to what CAVP tested: AES-128 and AES-256 keys, messages up to 64 KiB, tags of 1 to 16 bytes (the `size` parameter; 16 by default). The module computes a CMAC in one call, so the provider buffers the message. | E-50 |
| HMAC keymgmt and signature | crypto/hmac | The same HMAC, reached as an `EVP_PKEY` and `EVP_DigestSign`: the form libssl uses for the TLS 1.3 PSK binder in session resumption. Same digests and key floor; sign only, input up to 1 MiB. | E-20 |
| HKDF | crypto/hkdf (module fips140/hkdf) | KDA HKDF SP 800-56Cr1 (A6650, A8668), with the hashes of HMAC | E-03, E-39, E-50 |
| PBKDF2 | crypto/pbkdf2 | Password-Based Key Derivation; PBKDF, SP 800-132 (A6650). Served within the SP's approved conditions: salt of 128 bits or more, derived key of 112 bits or more, HMAC with SHA-2 or SHA-3, and at least one iteration. Outside these, PBKDF2 is refused (SP Table 8 lists short salts and keys as non-approved), including OpenSSL's SHA-1 default. Passwords of any length are accepted, as SP 800-132 sets no minimum. | E-39, E-50 |
| KBKDF | the module's `gcm.CounterKDF`, by linkname (`cmac_module.go`) | Key Derivation; KDF SP 800-108 (A6650, A8668), in the module's one counter-mode format: CMAC with AES-128, AES-192 or AES-256, a 16-bit counter first (`r` 16), a 1-byte label (`salt`), the zero separator, a 12-byte context (`info`), no length field (`use-l` 0), 32 bytes of output. OpenSSL's defaults for `r` and `use-l` differ, so callers must set both. | E-50 |
| EC keymgmt (P-224, P-256, P-384, P-521) | crypto/ecdh, crypto/ecdsa | Key Generation; ECDSA KeyGen, FIPS 186-5 (A6650, A8668). Named curves only: explicit curve parameters are refused. | E-03, E-40, E-49 |
| ECDH (P-256, P-384, P-521) | crypto/ecdh | Key Agreement; KAS-ECC-SSC SP 800-56Ar3 (A6650, A8668) | E-03, E-40, E-49 |
| ECDSA (P-224, P-256, P-384, P-521) | crypto/ecdsa SignASN1, PrivateKey.Sign, VerifyASN1 | Digital Signature; ECDSA SigGen/SigVer, FIPS 186-5 (A6650, A8668), with SHA2-224, SHA2-256, SHA2-384, SHA2-512, SHA2-512/224, SHA2-512/256 or SHA3-224 to SHA3-512; one-shot and streaming (EVP_DigestSign/VerifyUpdate). Deterministic ECDSA (Deterministic ECDSA SigGen) when the caller sets the nonce type to 1. | E-03, E-39, E-40, E-49 |
| ED25519 keymgmt | crypto/ed25519 | EDDSA KeyGen, FIPS 186-5 (SP Table 6). A public key supplied with a private one must match it. | E-49 |
| ED25519, ED25519ph signature | crypto/ed25519 Sign, VerifyWithOptions | EDDSA SigGen/SigVer, FIPS 186-5 (SP Table 6: Ed25519, pure and pre-hash, context of 0 to 255 bytes). Ed25519ph takes an optional context. SP Table 12's Digital Signature row names only RSA and ECDSA; the claim rests on Table 6 and on the module's service indicator, which reports both forms as approved. | E-49 |
| ML-KEM-768, ML-KEM-1024 keymgmt | crypto/mlkem | ML-KEM KeyGen, FIPS 203 (SP Table 6). Private keys are held as the 64-byte seed. | E-49 |
| ML-KEM-768, ML-KEM-1024 KEM | crypto/mlkem Encapsulate, Decapsulate | ML-KEM EncapDecap, FIPS 203 (SP Table 6). The module draws the encapsulation randomness. | E-49 |
| SecP384r1MLKEM1024 | crypto/ecdh and crypto/mlkem | TLS 1.3 key share that concatenates the ECDH and ML-KEM services above. CAVP tested each half; the combination is not a CAVP algorithm of its own. `fips=yes` here means that both halves are approved, as in OpenSSL's own FIPS provider. | E-49 |
| RSA key generation | crypto/rsa GenerateKey | Key Generation; RSA KeyGen, FIPS 186-5 probable primes (A6650, A8668), for the RSA and RSA-PSS key types. Moduli of 2048, 3072 or 4096 bits, e = 65537, two primes: the parameters CAVP tested. | E-48 |
| RSA-OAEP encryption and decryption | crypto/rsa EncryptOAEPWithOptions, PrivateKey.Decrypt | Key Encapsulation and Decapsulation; KTS-IFC, KTS-OAEP-basic, SP 800-56B Rev. 2 (A6650, A8668). Moduli of 2048, 3072 or 4096 bits and e = 65537; SHA-2 (224, 256, 384, 512, 512/224, 512/256) or SHA3 (224 to 512) for the digest and for MGF1, which may differ; optional label. The digest must be set: OpenSSL's default is SHA-1. The approved use is transporting keys. Every failed decryption returns the same result, with no output. | E-48 |
| RSA keymgmt | crypto/rsa Precompute, Validate | No approved service of its own: imports RSA public and private keys (under the RSA and RSA-PSS names). A private key has 2048, 3072 or 4096 bits, and needs d and two primes of equal length; the module derives the CRT values from them and checks the key, and CRT values supplied with it must match. Private values can be read back, as for EC keys (SP Tables 15 and 18 allow the output): PEM, DER and JWK encoding need it. Keys with RSA-PSS restrictions are refused. | E-40, E-46 |
| RSA signature | crypto/rsa SignPKCS1v15, SignPSS, VerifyPKCS1v15, VerifyPSS | Digital Signature; RSA SigGen and SigVer, FIPS 186-5 (A6650: PKCS#1 v1.5 and PSS, moduli 2048, 3072 and 4096), with SHA-224, SHA-256, SHA-384 or SHA-512; one-shot and streaming. SP Table 6 prints SHA2-224 alone for both; the CAVP record for A6650 lists SHA2-224, SHA2-256, SHA2-384 and SHA2-512. Refused where the module marks the key non-approved (`rsa.checkPublicKey`: a modulus under 2048 bits or of odd length, e of 2^16 or less; `rsa.checkPrivateKey`: more than two primes, primes of different lengths, no primes) and for a PSS salt longer than the hash (FIPS 186-5 section 5.4). | E-40, E-46 |
| Certificate, request and CRL signing (EC, Ed25519 and RSA keys) | none (the signatures are ECDSA, Ed25519 and RSA, above) | No service of its own: libcrypto builds the object and reads the signature's AlgorithmIdentifier from the provider (`algid.go`, an encoding of RFC 5758, RFC 8410, RFC 4055 and NIST SHA-3 identifiers). Refused for a signature the provider would not make, and for ECDSA with SHA2-512/224 or SHA2-512/256, which have no identifier. | E-46, E-49 |

## AES-GCM

| Use | Module service | Evidence |
|---|---|---|
| TLS 1.3 records, 128 and 256-bit keys | `NewGCMForTLS13` (below) | E-37 |
| TLS 1.2 records, 128 and 256-bit keys | `NewGCMForTLS12` (see "TLS 1.2") | E-42 |
| Encryption with no IV set, 128, 192 and 256-bit keys | `SealWithRandomNonce`, through `cipher.NewGCMWithRandomNonce` (`gcm_general.go`): the module draws the nonce from its DRBG (SP 2.7, IG C.H Scenario 2) | E-47 |
| Decryption, any 96-bit nonce, 128, 192 and 256-bit keys | `GCM.Open`; and AES-CTR for data that arrives before the tag | E-37, E-47 |

Encryption under generated nonces: the caller reads the nonce with
`EVP_CIPHER_CTX_get_updated_iv`, as with the default provider, and the
`iv-generated` parameter reports 1. A key takes one kind of nonce: once a
context has sealed under generated nonces, it and its copies refuse a
caller's, and the reverse. The 2^32 limit on messages per key (SP 800-38D
section 8.3) is counted per context and its copies; a caller that loads one
key into many contexts keeps count itself.

Decryption with the tag set after the data: the plaintext is released at
each update, before the tag is checked, as with every OpenSSL provider, and
final verifies the tag over the whole message with `GCM.Open`. The caller
must discard the plaintext if final fails. With the tag set first, nothing
is released until the tag verifies.

### Served through the module's TLS 1.3 GCM service

| Provider algorithm | Go implementation | Service | Evidence |
|---|---|---|---|
| AES-256-GCM, AES-128-GCM | The module's TLS 1.3 GCM (`crypto/internal/fips140/aes/gcm`, `NewGCMForTLS13`), reached through the linkname hook `crypto/tls.aeadAESGCMTLS13` (`gcm_tls13.go`) | Authenticated encryption; AES-GCM with the module's TLS 1.3 IV mechanism (SP 2.7). The module learns the static IV from the first record and refuses any nonce whose counter does not increase. Rows carry `fips=yes`, scoped by the SP to TLS 1.3 use (below). | E-30, E-31, E-37 |

Measured (E-37):
- The path runs under `GODEBUG=fips140=only`, which rejects non-approved
  operations; the general `cipher.NewGCM` path is rejected there.
- The module itself refuses a repeated record counter with the adapter's
  own check bypassed.
- Real TLS 1.3 connections through libssl complete in both directions
  against the default provider.

What the Security Policy says (E-16):
- SP 2.7 lists `NewGCMForTLS13` among the APIs the module implements
  to generate AES-GCM IVs: "enforced construction of deterministic
  nonces as specified in RFC 8446, Section 5.3, complying with IG C.H
  Scenario 1.a". That is the function this path ends in.
- The SP's non-approved entry for AES GCM is "Using arbitrary nonces
  for encryption". That is `cipher.NewGCM`, which the provider does not use.
- SP 2.1 gives the module's purpose as providing cryptographic
  functionality "to the Go standard library and other Go applications",
  and SP 2.11 says the module "only offers cryptographic services to
  calling applications and does not contain full implementations of
  industry protocols". The SP sets no condition on which code calls
  `NewGCMForTLS13`. The provider calls `crypto/tls`'s constructor,
  which calls it: standard-library code calling the module's named API.
- SP 2.7 sets one condition on use: IVs from `NewGCMForTLS13` "should
  be used in the context of the respective protocols".

Reading: the service is the approved one. The `crypto/tls` function is
unexported and kept linkable for outside users (go.dev/issue/67401), a Go
API-stability dependency tracked on page 09.

Scope: the SP's condition is the TLS 1.3 protocol context. OpenSSL's
libssl is a TLS 1.3 implementation and its record layer is that
context. The provider cannot tell libssl's record layer from another
caller, so a non-TLS caller gets the same rules (and the limits in the
refused table) but is outside the SP's condition and outside the
claim. The rows carry `fips=yes` on that basis:
the label states what the SP approves, TLS 1.3 record protection. A
cipher row cannot be limited to TLS callers, so the label does not
make application-level GCM approved; that use is outside the claim
and is listed as a limitation (page 09).

## Served, not approved

| Provider algorithm | Go implementation | Status | Evidence |
|---|---|---|---|
| SHA-1 | crypto/sha1, outside the Go Cryptographic Module (the module has no SHA-1) | Registered `fips=no`; description says "NOT approved" and cites no certificate. For non-security uses applications cannot avoid (WebSocket handshakes, ETags). A `fips=yes` fetch fails. Not accepted by HMAC, HKDF or ECDSA. Under `GODEBUG=fips140=only` Go refuses it and the provider fails cleanly at init. | E-01, E-14 |

## Composite operations

| Provider algorithm | Composition | Evidence |
|---|---|---|
| TLS13-KDF | The module's HKDF service plus RFC 8446 section 7.1 label framing; not the CAVP TLS13-KDF service row (module-internal; dispatch.c states this). The module's `tls13.ExpandLabel` would do the framing, but it is generic: `crypto/tls` holds it only as a compiler-generated instance that takes a type dictionary, and its other callers there fix the label. | E-03 |

## TLS 1.2

| Provider algorithm | Go implementation | Service | Evidence |
|---|---|---|---|
| TLS1-PRF | The module's TLS 1.2 KDF (`crypto/internal/fips140/tls12.PRF`), reached through `crypto/tls.prf12` | Key Derivation; TLS 1.2 KDF, SP 800-135 (CAST in SP Table 20), with SHA-256, SHA-384 or SHA-512. The classic master secret is refused: the extended master secret (RFC 7627) is required. Results equal the default provider's. | E-42 |
| AES-128-GCM, AES-256-GCM in TLS 1.2 record mode | The module's TLS 1.2 GCM (`NewGCMForTLS12`), reached through `crypto/tls.aeadAESGCM` | Authenticated encryption with an approved IV mechanism (SP 2.7: "enforced construction of deterministic nonces as specified in RFC 5288"). The provider numbers each sealed record's explicit nonce from zero; the module refuses one that does not increase. | E-42 |

Both `crypto/tls` functions are unexported and carry no linkname marker,
so the provider is linked with `-ldflags=-checklinkname=0` (page 09). Only
ECDHE suites with AES-GCM are served; CBC record mode is refused.

## Refused operations

| Operation | Status | Reason | Evidence |
|---|---|---|---|
| GCM nonce reuse within a key instance | Refused | The module's record counter must strictly increase: the same nonce again, an earlier nonce, or a nonce with a different fixed prefix is refused. A copied ctx shares the instance; re-keying a ctx with the same key keeps it. | E-30 (T10, T11), E-31, E-37 |
| Streaming GCM encrypt (multi-update data) | Refused | Go seals a whole message in one call; per-update sealing would reuse the keystream | E-30 (T1) |
| AES-192-GCM encryption under a caller's nonce | Refused | No TLS suite uses AES-192, so no approved IV mechanism covers it | E-47 |
| GCM decrypt in several updates with the tag set first | Refused | The plaintext is released after the tag verifies, which needs the whole message. Set the tag after the data to decrypt in pieces | E-47 |
| GCM tag shorter than 96 bits | Refused | SP 5247 Table 6 tag lengths are 96 to 128 bits. Under `GODEBUG=fips140=only`, Go verifies 128-bit tags only | E-39, E-47 |
| AES-ECB | Refused at fetch | The module runs it, but reports it as not approved | E-47 |
| HKDF or TLS13-KDF with an unknown mode | Refused | Modes are EXTRACT_AND_EXPAND, EXTRACT_ONLY, EXPAND_ONLY (names or 0-2), as the default provider | E-39 |
| CMAC with AES-192, a cipher other than AES-CBC, or a message over 64 KiB | Refused | CAVP tested AES-128 and AES-256 keys and messages up to 524288 bits. A message over the limit yields no tag. | E-50 |
| KBKDF in feedback mode, with HMAC or KMAC, or with any other counter, label, context, length field or output size | Refused | The module's counter KDF has one format. CAVP's feedback-mode tests cover HKDF-Expand, served as HKDF | E-50 |
| SSHKDF | Refused at fetch | CAVP tested the module's SSH KDF, but nothing can call it: `fips140/ssh.Keys` is a generic function in an internal package that no standard library package imports, so a build contains no code for it. Computing it from digest calls would run the KDF outside the module. | E-50 |
| KMAC | Refused at fetch | Not a service of the module | E-50 |
| TLS1-PRF and TLS13-KDF with SHA-224, SHA-512/224, SHA-512/256 or SHA-3 | Refused | CAVP tested SHA-256, SHA-384 and SHA-512 for the TLS 1.2 KDF, SHA-256 and SHA-384 for TLS 1.3 | E-50 |
| cSHAKE output under 2 or over 8192 bytes | Refused | Outside the lengths CAVP tested | E-50 |
| RSA encryption and decryption with PKCS#1 v1.5 or no padding, or with no padding set; TLS 1.2 RSA key exchange, which uses PKCS#1 v1.5 | Refused | Not approved for key transport; only OAEP is KTS-IFC | E-40, E-42, E-48 |
| RSA-OAEP with SHA-1, for the digest or MGF1, or with no digest set | Refused | Non-approved hash; OpenSSL's default is SHA-1. The module's service indicator does not check the MGF1 hash, so the provider does | E-48 |
| RSA-OAEP with a modulus other than 2048, 3072 or 4096 bits, e other than 65537, or an RSA-PSS key | Refused | CAVP tested these parameters only; an RSA-PSS key is for PSS only | E-48 |
| RSA key generation with another size, e other than 65537, more than two primes, or RSA-PSS restrictions | Refused | CAVP tested these parameters only; restrictions would not be enforced | E-48 |
| RSA key encapsulation (`EVP_PKEY_encapsulate`, RSASVE) | Refused | No entry point: the module has no such service | E-46, E-48 |
| RSA key with a modulus under 2048 bits or of odd length, or e of 2^16 or less | Private key refused at import, public key at verification | The module marks these keys non-approved | E-40, E-46 |
| RSA private key with a modulus other than 2048, 3072 or 4096 bits | Refused at import | CAVP tested these sizes only; the module reports other even sizes above 2048 bits as approved too. Verification accepts them | E-46 |
| RSA-PSS signing with a salt shorter than the hash | Refused | CAVP tested salts of the hash length only; verification accepts an explicit shorter one | E-46 |
| RSA private key with more than two primes, primes of different lengths, or no primes | Refused at import | The module marks these keys non-approved for signing | E-46 |
| RSA private key whose values disagree, or with only some of the CRT values | Refused at import | The module does not check d when it is given CRT values, so the provider has it derive them from d and compares. A refused key may survive as a libcrypto legacy key object; every operation on it fails. | E-46 |
| RSA-PSS with a salt longer than the hash, salt length "max", or 0 | Refused | FIPS 186-5 section 5.4; Go reads 0 as "auto". "auto" signs with, and accepts only, a salt of the digest length | E-40, E-46 |
| RSA signature with SHA-1, or with no digest set | Refused | SHA-224, SHA-256, SHA-384 and SHA-512 only | E-40, E-46 |
| RSA-PSS-restricted keys | Refused at import | The restrictions would not be enforced | E-40, E-46 |
| PKCS#1 v1.5 with an RSA-PSS key | Refused | An RSA-PSS key is for PSS only | E-40, E-46 |
| X25519, X448, Ed448, X25519MLKEM768 | Refused at fetch | Not in the module | E-13, E-49 |
| Other EC curves (secp256k1, Brainpool), explicit EC curve parameters | Refused at keygen and import | Named P-224, P-256, P-384 and P-521 only; a chain with an explicit-parameter key fails verification | E-40, E-49 |
| ECDH with P-224 | Refused | The module has it, but Go's `crypto/ecdh` does not offer it | E-49 |
| ECDSA with SHA-1, or a nonce type other than 0 and 1 | Refused | Not approved | E-49 |
| Ed25519ctx; a context with pure Ed25519 | Refused | The module reports Ed25519ctx as non-approved | E-49 |
| ML-KEM-512 | Refused at fetch | Not in the module | E-49 |
| SecP256r1MLKEM768 | Refused at fetch, not offered in TLS | OpenSSL 4.0's default group list prefers it to P-256, so serving it would change the key exchange of every default OpenSSL 4 endpoint | E-49 |
| ML-KEM private key given only in expanded form | Refused at import | Go accepts only the seed. With both, the key comes from the seed. The expanded key must have the right length and end in the seed's public key, its hash and z; Go gives no access to the part before them, so a difference there is not detected. | E-49 |
| ML-KEM encapsulation with caller-chosen randomness | Refused | FIPS 203 requires fresh randomness; the parameter is for testing | E-49 |
| ChaCha20-Poly1305 | Refused at fetch | Not registered | E-13 |
| TLS 1.1 and older | Blocked at protocol layer | No TLS 1.0/1.1 PRF (MD5-SHA1) | E-42 |
| TLS 1.2 CBC suites | Refused when the record layer is set up | TLS CBC record mode (MAC-then-encrypt) is not served | E-42 |
| TLS 1.2 without the extended master secret | Refused at the master secret | RFC 7627 required | E-42 |
| MD5 | Refused. OpenSSL 4: not registered, so a fetch fails. OpenSSL 3: a refused row is registered, so a fetch resolves to gofips and every use fails, as Wolfi's OpenSSL 3.6 base would otherwise serve MD5 (page 06) | Positive control proves the default would serve it | E-05, E-06, E-45 |
| HMAC signature over more than 1 MiB, with a key under 112 bits or a SHA-1 digest | Refused | The signature buffers its input (EVP_DigestSignFinal duplicates the context); the key and digest rules are the HMAC MAC's | E-42 |
| SHAKE with no output length | Refused at final | FIPS 202 has no default output length | E-39 |
| PBKDF2 with a salt under 128 bits, a key under 112 bits, HMAC-SHA-1, no digest, or iterations of 0 or less | Refused | Outside SP 800-132's approved conditions (SP Table 8) | E-39 |

Boundary of the GCM nonce rule (not a refusal): a brand-new ctx given
the same key bytes is a new key instance to the module, as it is to the
default provider, so the same nonce is accepted there (E-30, T10 note).
TLS derives a fresh key per connection and never does this.

X509_digest(SHA256) through gofips is verified on both ABIs (E-28):
the digest executes in Go, with fail-closed controls.
