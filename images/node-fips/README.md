# Node.js FIPS runtime base image

The `node` image with the gofips OpenSSL provider. The cryptographic
operations `node:crypto`, WebCrypto and `node:tls` perform through
OpenSSL's EVP interface run in the Go Cryptographic Module (CMVP #5247),
except SHA-1 (see "Served"); the few Node APIs that would
compute outside it throw (see "APIs that bypass the provider"). The
default and legacy OpenSSL providers are not loaded, so an operation gofips
does not serve fails instead of falling back.

Everything else (packages, versions, user, environment) is the
`node` image; `make test` keeps them identical.

## FIPS claim

The image relies on CMVP #5247 for the operations listed as served below.
gofips passes calls to the validated module unmodified. What the reliance
rests on, and the evidence for each condition, is in the gofips audit pack
([providers/gofips/docs/audit](../../providers/gofips/docs/audit/README.md)).

The configuration that makes this hold is set in the image:

- `OPENSSL_CONF=/etc/ssl/openssl-gofips.cnf` loads gofips and `base` only,
  in both OpenSSL libraries the image ships: OpenSSL 4, which Node uses,
  and OpenSSL 3, for native modules built against `libssl.so.3` (such as
  Prisma's engines). A process that loads both shares one gofips.
- `GODEBUG=fips140=on` runs the Go module in approved mode.

Changing either one, or loading another provider (including with
`--openssl-legacy-provider`), takes the image outside the claim.

## Served

| Area | Algorithms |
|---|---|
| Hashes | SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224, SHA-512/256, SHA3-224/256/384/512, SHAKE128, SHAKE256 |
| MACs | HMAC with a SHA-2 or SHA-3 hash (keys of 112 bits or more) |
| Key derivation | HKDF (see "APIs that bypass the provider"), PBKDF2 (salt of 128 bits or more, derived key of 112 bits or more, SHA-2 or SHA-3) |
| Elliptic curve | P-224, P-256, P-384 and P-521: key generation, ECDSA sign and verify (SHA-2, SHA-3), and ECDH except with P-224. Ed25519 key generation, sign and verify |
| ML-KEM | ML-KEM-768 and ML-KEM-1024: key generation, encapsulation, decapsulation |
| RSA | Key generation (2048, 3072 or 4096 bits, public exponent 65537); sign and verify, PKCS#1 v1.5 and PSS, SHA-224/256/384/512; encrypt and decrypt with OAEP and a SHA-2 or SHA-3 `oaepHash`. Private keys and encryption use 2048, 3072 or 4096 bits; verification accepts 2048 bits or more |
| Ciphers | AES-CBC and AES-CTR with 128, 192 and 256-bit keys; AES-128-GCM and AES-256-GCM; AES-192-GCM decryption |
| Random | `crypto.randomBytes`, `crypto.randomUUID`, WebCrypto `getRandomValues` |
| TLS | TLS 1.3, and TLS 1.2 with AES-GCM and the extended master secret; see below |

SHA-1 is served for non-security uses (WebSocket handshakes, ETags) and is
not approved. AES-GCM is approved for TLS records; application use of
`createCipheriv('aes-256-gcm')` works but is outside the claim, because the
application chooses the nonce, and its nonce check is per cipher object, not
per key. For application data, AES-CBC or AES-CTR with an HMAC is inside it.

## APIs that bypass the provider

These Node APIs call libcrypto's built-in low-level code instead of EVP, so
their work would not reach gofips. In this image they throw
`ERR_TEMPER_FIPS_UNAVAILABLE`:

- `createDiffieHellman`, `getDiffieHellman`, `createDiffieHellmanGroup`
  and the `DiffieHellman` classes (finite-field DH). Use ECDH.
- `crypto.generatePrime`, `crypto.checkPrime` and their `Sync` forms.
- `ECDH.prototype.setPrivateKey` and `ECDH.convertKey`, and any use of an
  EC private key given as a JWK or as a raw scalar
  (`format: 'raw-private'`), which libcrypto rebuilds from the scalar:
  `createPrivateKey`, `createPublicKey`, `sign`, `verify`,
  `createSign().sign`, `createVerify().verify`, the public and private
  encrypt and decrypt functions, `encapsulate` and `decapsulate`, and
  WebCrypto `importKey('jwk', …)` and `unwrapKey('jwk', …)` for ECDSA and
  ECDH. Import EC private keys as PKCS#8 (DER or PEM) instead, which goes
  through the module.

A preloaded guard (package `temper-node-fips`) does this, through
`NODE_OPTIONS=--require=/usr/lib/node-fips/guard.js` in the image's
environment. Node processes and worker threads that inherit the
environment load it. One started with its own environment (a `Worker` or
child process given `env`) or an application that sets `NODE_OPTIONS`
itself must keep that `--require`, or the guard is not loaded there and
these APIs compute outside the module again. Check with
`globalThis[Symbol.for("temper.node-fips.guard")]`.

The guard covers these APIs as Node exposes them. It stops ordinary use,
not code written to get around it (for example by reaching Node's
internals), and native addons that call libcrypto directly are outside
the claim.

`NODE_OPTIONS` also sets `--tls-cipher-list` to the suites gofips serves,
so a Node TLS server or client never selects a suite the provider would
refuse. An application that replaces `NODE_OPTIONS` without it still fails
closed on such a suite, but may fail to connect where a served suite was
available.

HKDF (`hkdfSync`, WebCrypto HKDF): Node computes the extract step itself
with HMAC, which runs in the module, keyed by the salt, then asks gofips
only for the expand step. So the provider's 112-bit minimum on the input
key does not apply: use secrets of at least 112 bits, as SP 5247 requires
for HKDF. A non-empty salt shorter than 14 bytes fails, because it becomes
the HMAC key.

## Refused

These fail with an error such as `ERR_OSSL_EVP_UNSUPPORTED`:

- MD5, MD4, RIPEMD-160, BLAKE2.
- RSA encryption and decryption with PKCS#1 v1.5, no padding, or SHA-1.
  Node's default `oaepHash` is `sha1`, so `publicEncrypt` and
  `privateDecrypt` need an explicit one, such as `sha256`.
- RSA key generation with other sizes or public exponents, and RSA-PSS key
  pairs with a `hashAlgorithm`, `mgf1HashAlgorithm` or `saltLength`.
- RSA signing or verification with SHA-1, a key under 2048 bits or a public
  exponent below 65537, or PSS with a salt longer than the hash (all
  non-approved in the module).
- RSA private keys of sizes other than 2048, 3072 and 4096 bits, and PSS
  signing with a salt that is not of the hash length. Without a
  `saltLength`, PSS signing uses the hash length, not Node's documented
  maximum length.
- X25519, Ed448, X448, and EC curves other than P-224, P-256, P-384 and
  P-521; key exchange with P-224.
- ChaCha20-Poly1305, AES-ECB, AES-192-GCM encryption, scrypt.
- PBKDF2 with a short salt or key, or with SHA-1; HMAC with a key under
  112 bits.
- TLS 1.1 and below; TLS 1.2 CBC suites, and TLS 1.2 without the extended
  master secret.

## TLS

TLS 1.3, and TLS 1.2 with AES-GCM and the extended master secret
(RFC 7627), with P-256, P-384 or P-521 key exchange and server and client
certificates that are ECDSA (P-256, P-384, P-521), Ed25519 or RSA (2048
bits or more), in chains signed with ECDSA, Ed25519 or RSA (PKCS#1 v1.5 or
PSS) and SHA-2. Most public HTTPS services meet this; the smoke test connects to
packages.wolfi.dev (TLS 1.3) and registry.npmjs.org (TLS 1.2) with
verified chains. Session tickets and resumption work, as client and as
server.

An RSA certificate the image itself presents, as server or client, needs a
key of 2048, 3072 or 4096 bits.

A connection fails when the server:

- supports only TLS 1.1 or older, or TLS 1.2 without AES-GCM or without
  the extended master secret; or
- presents a chain with a SHA-1 signature, an RSA key under 2048 bits, or
  an RSA public exponent below 65537.

## Use

Install dependencies in a `node-builder` stage, which has npm and the
default OpenSSL provider, and copy the result into this image, which has
neither:

    FROM ghcr.io/malisec/temper/node-builder@sha256:<digest> AS build
    WORKDIR /app
    COPY package*.json ./
    RUN npm ci --omit=dev
    COPY . .

    FROM ghcr.io/malisec/temper/node-fips@sha256:<digest>
    COPY --from=build --chown=65532:65532 /app /app
    ENTRYPOINT ["/usr/bin/node", "/app/server.js"]

Check a container's provider set:

    docker run --rm --entrypoint /usr/bin/node <image> -e \
      'console.log(require("fs").readFileSync("/proc/self/maps","utf8").includes("gofips.so"))'

`tests/smoke-node-fips.js` checks the served and refused lists above, except
the extended master secret requirement and the RSA key limits, which the
provider suites check.

## Tags

Two lines are published in this repository: 26 (active LTS, this
directory) and 24 (maintenance LTS, `images/node-fips-24`).

- `node-fips:26` follows the newest release on the 26 line (forward only).
- `node-fips:24` follows the newest release on the 24 line (forward only).
- `node-fips:26-YYYY.MM.DD`, `node-fips:24-YYYY.MM.DD` and
  `node-fips:YYYY.MM.DD` (the 26 line) never move.
- `node-fips:latest` follows the newest release of the 26 line.

Pin a digest for reproducible builds.
