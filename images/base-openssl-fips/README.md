# base-openssl-fips: glibc and OpenSSL runtime base, FIPS

The `base-openssl` image with the gofips OpenSSL provider. Cryptographic
operations that programs perform through OpenSSL's EVP interface and TLS
stack, in OpenSSL 3 and OpenSSL 4 alike, run in the Go Cryptographic Module
(CMVP #5247). The default and legacy OpenSSL providers are not loaded, so
an operation gofips does not serve fails instead of falling back.

Everything else (packages, versions, user, environment) is the
`base-openssl` image; `make test` keeps them identical.

## FIPS claim

The image relies on CMVP #5247 for the operations gofips serves. What the
reliance rests on, and the evidence for each condition, is in the gofips
audit pack ([providers/gofips/docs/audit](../../providers/gofips/docs/audit/README.md)).

The configuration that makes this hold is set in the image:

- `OPENSSL_CONF=/etc/ssl/openssl-gofips.cnf` loads gofips and `base` only,
  in both OpenSSL libraries. A process that loads both shares one gofips.
  `temper-gofips` also installs it as `/etc/ssl/openssl.cnf`.
- `GODEBUG=fips140=on` runs the Go module in approved mode.

Changing either one, or loading another provider, takes the image outside
the claim.

## Served and refused

The algorithms are gofips's, as listed in the `node-fips` README
([Served](../node-fips/README.md#served),
[Refused](../node-fips/README.md#refused) and
[TLS](../node-fips/README.md#tls)): SHA-2, SHA-3, HMAC, HKDF, PBKDF2,
P-224 to P-521, Ed25519, ML-KEM, RSA (signatures, key generation, OAEP),
AES-CBC, AES-CTR, AES-GCM, TLS 1.3, and TLS 1.2 with AES-GCM and the
extended master secret. MD5, RSA encryption with PKCS#1 v1.5 or SHA-1,
X25519, ChaCha20-Poly1305 and TLS 1.2 CBC suites fail.

## Outside the claim

- Cryptography a program does not do through OpenSSL: its own
  implementations, or a library bundled into it.
- libcrypto's deprecated low-level APIs, which compute in libcrypto
  itself (audit page 09): DH (`DH_generate_key`), EC (`EC_KEY_generate_key`,
  `ECDH_compute_key`, `ECDSA_do_sign`, `EC_POINT_mul`), RSA
  (`RSA_generate_key_ex`, `RSA_sign`, `RSA_private_decrypt`), BIGNUM prime
  generation, and HMAC composed with `HMAC_CTX`. The `node-fips` image
  blocks Node's equivalents with a guard; a C or C++ program on this image
  must avoid them.
- A program that links its own OpenSSL statically, or sets its own
  OpenSSL config.

## Use

```dockerfile
FROM ghcr.io/malisec/temper/base-openssl-fips@sha256:<digest>
COPY --from=build /out/server /usr/bin/server
ENTRYPOINT ["/usr/bin/server"]
```

Check that a running process has gofips and not the default provider: its
`/proc/<pid>/maps` lists `gofips.so`.

`tests/smoke-fips.sh` runs the dual OpenSSL check
(`providers/gofips/testdata/dual_openssl.c`) in this image: OpenSSL 3 and 4
in one process, each with gofips as its only crypto provider.
