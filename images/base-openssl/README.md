# base-openssl: glibc runtime base with OpenSSL

`base-glibc` plus Wolfi's OpenSSL, for dynamically linked C and C++
programs that use the system's OpenSSL instead of bundling their own.
`base-openssl-fips` is the same image with OpenSSL's cryptography served by
the gofips provider.

## Package set

| package                                         | purpose |
|-------------------------------------------------|---------|
| `wolfi-baselayout`                              | minimal Wolfi filesystem layout; pulls `ca-certificates-bundle` |
| `glibc`                                         | the GNU C library runtime |
| `openssl-3.6-libssl`, `openssl-3.6-libcrypto`   | OpenSSL 3 (`libssl.so.3`, `libcrypto.so.3`) |
| `openssl-4.0-libssl`, `openssl-4.0-libcrypto`   | OpenSSL 4 (`libssl.so.4`, `libcrypto.so.4`) |

Both OpenSSL major versions are present: Wolfi's OpenSSL 3 packages depend
on OpenSSL 4's. A program built against either finds its library. No
`openssl` command, no shell, no package manager.

`apko.lock.json` records the exact versions for x86_64 and aarch64.

## Properties

- Runs as nonroot UID 65532.
- Empty OCI entrypoint (`entrypoint: {}`), since it is a base.
- Built for `amd64` + `arm64`.

## Usage

Build in `base-glibc-dev` (or a builder with the OpenSSL headers), ship on
this image, and copy in any other libraries the program needs:

```dockerfile
FROM ghcr.io/malisec/temper/base-openssl@sha256:<digest>
COPY --from=build /out/server /usr/bin/server
ENTRYPOINT ["/usr/bin/server"]
```

A program that links OpenSSL statically does not use these libraries; use
`base-glibc` for it.
