---
last_updated: 2026-12-24
---

# 07 Performance

Every release's evidence bundle carries that release's benchmark: the
capture's amd64 run (`bench-gofips-amd64.log`, `bench-control-amd64.log`)
and the native run on each architecture's CI runner
(`suites-*/gofips-bench.log`, E-41). The table below is one amd64 run of
the same benchmark, from 2026-12-24, as a reference point; hosted runners
are shared, so treat any single run as indicative.

## In-image TLS benchmark

`run-tls-bench.sh` runs `node-tls-bench.js` in the Temper node image
(Node 26.13.1, OpenSSL 4.0.3): gofips-only config versus a
default-provider control, identical surfaces (TLS 1.3, ECDSA P-256,
AES-256-GCM-SHA384, prime256v1, SSL_OP_NO_TICKET), 3 rounds each,
medians across rounds (E-25). The concurrent phase runs 100 handshakes,
20 in flight.

| Metric | Control | gofips | Delta |
|---|---|---|---|
| serial handshake median | 2.77 ms | 3.70 ms | +33.3% |
| serial handshake p95 | 2.97 ms | 4.45 ms | +49.7% |
| serial handshakes/sec | 360 | 270 | -25.0% |
| concurrent median | 57.40 ms | 67.88 ms | +18.2% |
| concurrent handshakes/sec | 344 | 293 | -15.0% |
| bulk echo (16 MiB each way) | 103.9 MiB/s | 92.8 MiB/s | -10.7% |
| process CPU, last round | 2670 ms | 3280 ms | +22.8% |
| peak RSS | 108.2 MB | 117.6 MB | +8.6% |

Zero failed handshakes in either run.

These figures move with host load, and the capture runs the benchmark
alongside the other suites. Treat them as order of magnitude.

## Digests and ciphers

`testdata/evp_bench.c` times one message with a new context, as an
application's one-shot call. One run on an 8-core amd64 host with OpenSSL
3.0.13; the ratios are gofips time over default-provider time, on 1 and 4
threads.

| Operation | Bytes | Default | gofips | 1 thread | 4 threads |
|---|---|---|---|---|---|
| SHA-256 | 16 | 0.64 us | 1.06 us | 1.7 | 1.7 |
| SHA-256 | 4096 | 12.63 us | 15.03 us | 1.2 | 1.1 |
| AES-256-GCM encrypt | 16 | 1.52 us | 4.36 us | 2.9 | 4.2 |
| AES-256-GCM encrypt | 65536 | 23.87 us | 31.36 us | 1.3 | 1.4 |
| AES-256-CTR decrypt | 16 | 1.02 us | 2.69 us | 2.6 | 4.0 |
| AES-256-CTR decrypt | 65536 | 22.66 us | 29.61 us | 1.3 | 1.4 |

Every call from C into Go costs about 0.2 us and takes one process-wide lock
in the Go runtime, which limits a process to about 5 million such calls a
second on any number of threads. A short SHA-2 message takes one call, an AES
message three. Large messages, and one context used for many messages, are
the cheapest.
