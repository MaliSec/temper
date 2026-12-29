---
last_updated: 2026-12-24
---

# 09 Limitations

## Validation status

- The adapter (`gofips.so`) relies on the validated Go module when the
  SP's conditions hold: digest match and build marker (E-08), integrity
  and KATs at init (E-09), a listed OE (page 02). Every "validated"
  statement applies to the Go module alone, in approved mode, on the
  terms of #5247 (E-11, E-16).
- The OpenSSL RAND op is a pass-through with no-op instantiate/reseed and
  no caller entropy forwarding (page 11); the module's DRBG state is not
  exposed through the public Go API, and the module handles entropy
  internally (E-10).

## AES-GCM and SHA-1

- The TLS 1.3 GCM path relies on `crypto/tls.aeadAESGCMTLS13`, an
  unexported function Go keeps linkable for existing outside users. It
  is not public Go API, so a toolchain change could alter or remove it.
  The function it calls, `NewGCMForTLS13`, is an approved IV API in SP
  2.7 (page 03).
- TLS 1.2 relies on `crypto/tls.prf12` and `crypto/tls.aeadAESGCM`, which
  call the module's TLS 1.2 KDF and `NewGCMForTLS12`. They carry no
  linkname marker, so the provider is linked with
  `-ldflags=-checklinkname=0`, which disables that linker check for the
  whole provider build. A toolchain that changes either function fails
  E-42 in CI.
- The SP conditions that API on use "in the context of the respective
  protocols". The claim therefore covers GCM encryption of TLS records and
  under nonces the module generates. Encryption under a nonce an
  application chose is outside it, even though the GCM rows carry
  `fips=yes`: a cipher row cannot be limited to TLS callers.
- Node's `createCipheriv` and most other application APIs require an IV, so
  they cannot ask for a generated nonce; EVP callers can.
- GCM encrypts a message in one update; a second data update is refused.
  Decryption in pieces works only with the tag set after the data, and then
  releases plaintext before the tag is checked (page 03).
- GCM nonce uniqueness is per key instance. A brand-new ctx given the
  same key bytes starts a new instance (page 03).
- SHA-1 is served outside the validated module and is not approved. A
  consumer that needs SHA-1 cannot run under `GODEBUG=fips140=only`,
  because Go refuses SHA-1 there.
- MD5 is never served: unregistered under OpenSSL 4, and a refused row
  under OpenSSL 3 (page 06). Applications that call MD5 through Node's
  crypto fail on that call.

## EC curves, Ed25519 and ML-KEM

- P-224 is for signatures only: Go's `crypto/ecdh` has no P-224, although
  the module does (E-49).
- ML-KEM private keys are 64-byte seeds. An expanded private key without
  its seed cannot be imported, and the expanded form cannot be read back
  (E-49).
- TLS uses ML-KEM only when both ends list a group for it: MLKEM768,
  MLKEM1024 or SecP384r1MLKEM1024. None is in an OpenSSL default list. The
  hybrids that are, X25519MLKEM768 and (in OpenSSL 4.0) SecP256r1MLKEM768,
  are not served: X25519 is not in the module, and SecP256r1MLKEM768 would
  replace P-256 as the default (E-49).
- Hybrid keys exist only for a TLS handshake: they cannot be imported or
  exported (E-49).
- Default group lists still negotiate P-256. With a peer that has P-384 and
  P-521 but not P-256, the connection can use P-521: when the peer prefers
  it, or in TLS 1.2 when a client uses the default list of an OpenSSL
  before 3.5, which has P-521 first. Set the group list to choose.

## RSA, P-384, PBKDF2 and SHA-3

- RSA encryption and decryption need OAEP padding and an explicit SHA-2 or
  SHA-3 digest. A caller that sets no digest gets OpenSSL's SHA-1 default
  and is refused; ciphertexts made with SHA-1 cannot be decrypted. PKCS#1
  v1.5, and with it TLS 1.2 RSA key exchange, is refused (E-48).
- OAEP is approved for transporting keys (KTS-IFC). The provider cannot
  tell a key from other data: encrypting anything else is the caller's
  responsibility.
- RSA keys are generated with 2048, 3072 or 4096 bits and e = 65537, and
  the progress callback is not called (E-48).
- RSA refuses keys the module marks non-approved (a modulus under 2048
  bits or of odd length, e of 2^16 or less, more than two primes, primes of
  different lengths) and PSS salts longer than the hash. PSS with salt
  length "auto" signs with, and accepts only, a salt of the digest length,
  because Go cannot report the salt length it detected; an explicit salt
  length of 0 is refused for the same reason, and so is "max". The default
  provider signs with the longest salt for "auto"; a verifier that insists
  on that length rejects the signature (E-40, E-46).
- CAVP tested RSA signatures at 2048, 3072 and 4096 bits, with a PSS salt
  of the hash length. Signing is limited to these. Verification also
  accepts other even moduli above 2048 bits and shorter explicit salts,
  which the module reports as approved (E-46).
- The module does not test an imported RSA key's factors for primality. It
  verifies each signature before returning it, so a key with a composite
  factor signs nothing (E-46).
- The provider zeroes its own copy of an RSA private key when the key is
  freed. The module has no zeroization call for the copy it holds (SP Table
  16: zeroized on reboot or unload). In a forked child this covers the
  child's copy of the key, not the one inherited in the parent's memory.
- An RSA private key, or an EC key with explicit curve parameters, that
  gofips refuses at import can remain a libcrypto legacy key object.
  Every cryptographic operation on it fails, and a certificate chain
  containing an explicit-parameter key fails verification (E-40).
- PBKDF2 refuses requests outside SP 800-132's approved conditions. OpenSSL
  defaults the PBKDF2 digest to SHA-1, so callers must set a SHA-2 or SHA-3
  digest (E-39).
- CMAC takes messages of up to 64 KiB, the longest CAVP tested, and holds
  them in memory: the module computes a CMAC in one call (E-50).
- KBKDF serves one parameter set, the module's counter-mode KDF with a
  32-byte output (page 03). SSHKDF is not served: the module's SSH KDF
  cannot be called from outside it (E-50).
- CMAC and KBKDF reach the module's `aes/gcm` functions by linkname, at the
  path of the validated version. They are not public Go API: a toolchain
  that changes them fails to link or fails E-50.
- SHAKE needs an explicit output length; OpenSSL 4.0 has no default (E-39).
- TLS 1.2 needs AES-GCM and the extended master secret: a peer that
  offers only CBC suites, or no extended master secret, cannot connect
  (E-42).
- With OpenSSL 3.0 under `GODEBUG=fips140=only`, certificate chains do not
  verify: Go refuses SHA-1, libcrypto then has no certificate fingerprints,
  and OpenSSL 3.0.13 builds no chain without them. OpenSSL 3.5, 3.6.5 and
  4.0.3 do (E-38, note 3). The supported configuration (`fips140=on`) is not
  affected.
- OpenSSL's deprecated `HMAC_CTX` API composes HMAC in libcrypto from
  digest calls, outside the module, without the provider's key floor.
  CPython's `hmac` module uses it; the python-fips image replaces that
  module with one that computes every HMAC through the provider
  (`packages/python-fips-3.14`, `packages/python-fips-3.13`).
  Other callers of `HMAC_CTX` are outside the claim.
- The claim covers operations that reach the provider through OpenSSL's EVP
  interface. libcrypto's deprecated low-level APIs compute in libcrypto
  itself: DH (`DH_generate_key`), EC (`EC_KEY_generate_key`,
  `ECDH_compute_key`, `ECDSA_do_sign`, `EC_POINT_mul`), RSA
  (`RSA_generate_key_ex`, `RSA_sign`, `RSA_private_decrypt`) and BIGNUM
  prime generation. In node-fips the DH, EC and prime functions back
  `createDiffieHellman` and `getDiffieHellman`, `generatePrime` and
  `checkPrime`, and `ECDH.setPrivateKey` and `ECDH.convertKey`; a preloaded
  guard (`temper-node-fips`, via `NODE_OPTIONS`) makes those APIs throw. An
  application that replaces `NODE_OPTIONS` without the guard's `--require`
  removes it (images/node-fips/README.md). Native addons that call these
  libcrypto APIs directly are outside the claim.
- Node computes HKDF-Extract itself with one-shot HMAC (in the module) and
  asks the provider only for HKDF-Expand, so the provider's 112-bit minimum
  on the input key does not apply to Node's `hkdfSync` and WebCrypto HKDF.
  Callers must use secrets of at least 112 bits (SP 5247 Table 8).
- AES-GCM tags are read and set at 96 to 128 bits only; decryption needs
  the full 16-byte tag, because the module's TLS 1.3 GCM verifies only full
  tags.

## Platform and build

- arm64: native evidence comes from GitHub's arm64 runners (E-41), not
  from the capture host, which is amd64. arm64 performance figures come
  from the same runs, on shared hosted runners, and vary more than the
  amd64 capture (page 07). The qemu evidence (E-12) is functional only.
- Explicitly empty HKDF salt on OpenSSL below 3.5: gofips treats an empty
  salt as present, as OpenSSL 3.5+ does. The 3.0 default provider ignores
  an empty salt, so a direct EVP_KDF caller on 3.0 gets a different result
  from gofips than from the default provider. TLS 1.3 handshakes are
  unaffected (E-38).

## Go runtime caveats

- A Go release can change GODEBUG defaults or fips140 switch semantics;
  the exclusive-FIPS gate is the build stamp plus `crypto/fips140.Enabled()`
  cross-checked against `GODEBUG` (E-24). Re-verify the gate on any
  toolchain upgrade.
- Signal handlers: Go requires every handler in the process to be installed
  with `SA_ONSTACK`. One without it can run on a small goroutine stack and
  corrupt memory. Package `temper-gofips` ships `/usr/lib/gofips/onstack.so`,
  which adds the flag to every handler, and loads it into every program
  through `/etc/ld.so.preload`. A host that uses `gofips.so` without it, or
  installs handlers by a direct system call, has to set the flag itself.
  The handler glibc installs at the first `pthread_cancel` is not covered: do
  not cancel threads that may be inside the provider.
- The library must be linked with `asyncpreemptoff=1` (page 04); otherwise
  Go's threads take the host's `SIGURG`. The provider refuses to start
  without it.
- `fork()` without `exec`: Go does not work in the child, so the child's
  first call into the provider loads a second copy of `gofips.so`, which runs
  its own integrity check and self-tests. Keys, digests in progress and
  signature contexts carry over. An AES context does not keep its key, so a
  TLS connection opened before the fork works only in the parent: both
  processes would otherwise encrypt under one key and counter. A MAC in
  progress and a KDF context fail in the child. Freeing a key there wipes
  the copy's key, not the parent's, whose memory the child keeps until it
  exits. A fork waits for the provider calls other threads are making, such as
  an RSA key generation. The child aborts at its first call, even one that
  only frees a key, if it cannot load the copy: this needs `/proc` and, for
  the first fork, the library file, unchanged.
- A child made by a signal handler that interrupted the provider gets none of
  the parent's objects. It can call `exec` or `_exit`, and aborts if it uses
  the provider.
- If a host's own `pthread_atfork` handler waits for a lock held by a thread
  that calls the provider, the fork takes up to half a second longer. The
  child then gets the parent's keys, except any made in that time, and none
  of its other operations: using one fails.
- A child can hang if its first call into the provider overlaps the `dlopen`,
  in another thread, of a library whose constructor uses the provider.
- A child forked while another thread is inside OpenSSL can hang on a lock
  that thread held. This is OpenSSL's, and happens with its default provider
  too.

## CI

- CI runs the provider suites on pull requests and pushes to main (job
  `gofips-provider-suites`, E-29), and each release runs them against the
  shipped provider (E-43).
