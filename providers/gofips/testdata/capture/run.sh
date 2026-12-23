#!/usr/bin/env bash
# run.sh: capture the gofips evidence from this tree into an output
# directory. The release workflow runs it for the evidence bundle; it is
# also runnable locally. See README.md.
# Usage: run.sh <out-dir> [work-dir]   (work-dir default: ${TMPDIR:-/tmp}/gofips-capture)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../../../.." && pwd)"
OUTDIR="${1:?usage: run.sh <out-dir> [work-dir]}"
W="${2:-${TMPDIR:-/tmp}/gofips-capture}"
mkdir -p "$W" && W="$(cd "$W" && pwd)"
GO_TGZ_SHA256=9849f4e04ee35303714e34fbc3ac8ab44ea3e448a95aa182f91e3b9b79c710ec   # go1.26.11.linux-amd64.tar.gz
# The matrix and arm64 containers, by digest. Debian's apt packages are not
# pinned by this; assemble.py fails if a matrix file's OpenSSL is not its
# label.
GOLANG_IMAGE=docker.io/library/golang:1.26.11@sha256:4165ee6bf3b7811fd7b40373290405c83d0167dcb87ee5f29c427cdcef45ff8f
UBUNTU_IMAGE=docker.io/library/ubuntu:24.04@sha256:73b999393d07f2bf65a40373778a44dc9a6d54ad7718d29247d8ff9413c4d6a8
# OpenSSL 3.6.5 as the node images ship it, with OpenSSL 4.0.3 beside it
# for the two-library test: WOLFI_IMAGE, WOLFI_PACKAGES, OSSL4_HEADERS.
# shellcheck source=../dual-openssl.env
. "$HERE/../dual-openssl.env"
U=(-e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)")
say() { echo "==> $*"; }

for t in docker python3 apko; do
  command -v "$t" >/dev/null || { echo "$t required on PATH (apko: make install-tools)" >&2; exit 1; }
done
rm -rf "$W/out" "$W/out-arm64" "$W/out-parity" "$W/failed" "$W"/matrix-*.txt "$W"/*.log
mkdir -p "$W/out" "$W/out-arm64" "$W/out-parity" "$W/shared" "$W/dist"

# On failure, keep the logs in $W/failed, with the test key and shared secret
# that debug traces print redacted as in assemble.py.
redact() { sed -E '/^gofips:/ s/\b(priv|secret)=[0-9a-f]{16,}/\1=<redacted>/g' "$1"; }
keep_logs() {
  local rc=$? f
  [ "$rc" != 0 ] || return 0
  set +e # a failed copy must not stop the rest
  for f in "$W"/*.log "$W"/matrix-*.txt "$W"/out*/*; do
    [ -f "$f" ] || continue
    mkdir -p "$W/failed/$(dirname "${f#"$W"/}")"
    redact "$f" > "$W/failed/${f#"$W"/}"
  done
  for f in ${failed[@]+"${failed[@]}"}; do
    echo "---- $f (last 40 lines)"; redact "$W/$f" | tail -n 40
  done >&2
  echo "logs: $W/failed" >&2
}
failed=()
trap keep_logs EXIT

say "capture image"
docker build -q -t gofips-capture:local "$HERE" >/dev/null
say "node and go-builder images from the committed lockfiles"
for i in node go-builder; do
  (cd "$REPO" && OUT_DIR="$W/dist" ./scripts/build.sh --images --image "$i" --arch x86_64 >/dev/null)
  docker load -q < "$W/dist/$i.tar"
done
say "OpenSSL 3.5.9 compat pair"
[ -f "$W/compat/libcrypto.so.3" ] || bash "$REPO/providers/gofips/testdata/fetch-compat-openssl3.sh" "$W/compat" >/dev/null
say "genuine OpenSSL FIPS provider"
[ -f "$W/fips/fips.so" ] || bash "$HERE/fetch-fips-provider.sh" "$W/fips" >/dev/null
# Pulled here: a pull inside the captures would write into their output.
docker pull -q "$GOLANG_IMAGE" >/dev/null
docker pull -q "$UBUNTU_IMAGE" >/dev/null
docker pull -q "$WOLFI_IMAGE" >/dev/null

say "captures: host suites, arm64, parity, OpenSSL 3.0.13 / 3.5 / 3.6.5 / 4.0.3 matrix (parallel)"
docker run --rm --network host "${U[@]}" -e SHARED="$W/shared" -v "$W/shared:$W/shared" \
  -v /var/run/docker.sock:/var/run/docker.sock -v "$REPO:/src:ro" -v "$W/compat:/compat:ro" \
  -v "$W/out:/out" -v "$HERE/host.sh:/run.sh:ro" gofips-capture:local bash /run.sh > "$W/host.log" 2>&1 &
pids+=("$!"); logs+=(host.log)
docker run --rm "${U[@]}" -v "$REPO:/src:ro" -v "$W/out-arm64:/out" -v "$HERE/arm64.sh:/run.sh:ro" \
  "$GOLANG_IMAGE" bash /run.sh > "$W/arm64.log" 2>&1 &
pids+=("$!"); logs+=(arm64.log)
docker run --rm "${U[@]}" -v "$REPO:/src:ro" -v "$W/compat:/compat:ro" -v "$W/fips:/fips:ro" \
  -v "$W/out-parity:/out" -v "$HERE/parity.sh:/run.sh:ro" gofips-capture:local bash /run.sh > "$W/parity.log" 2>&1 &
pids+=("$!"); logs+=(parity.log)
M=(-v "$REPO:/src:ro" -v "$HERE/matrix.sh:/matrix.sh:ro")
docker run --rm "${M[@]}" gofips-capture:local bash /matrix.sh > "$W/matrix-4.0.3.txt" 2>&1 &
pids+=("$!"); logs+=(matrix-4.0.3.txt)
docker run --rm "${M[@]}" "$GOLANG_IMAGE" bash -c \
  'apt-get update -qq >/dev/null && apt-get install -y -qq libssl-dev pkg-config openssl >/dev/null 2>&1; bash /matrix.sh' \
  > "$W/matrix-3.5.txt" 2>&1 &
pids+=("$!"); logs+=(matrix-3.5.txt)
docker run --rm "${M[@]}" -e GO_TGZ_SHA256="$GO_TGZ_SHA256" "$UBUNTU_IMAGE" bash -c '
  apt-get update -qq >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl ca-certificates gcc libc6-dev libssl-dev pkg-config openssl >/dev/null 2>&1
  curl -fsSL https://go.dev/dl/go1.26.11.linux-amd64.tar.gz -o /tmp/go.tgz
  echo "$GO_TGZ_SHA256  /tmp/go.tgz" | sha256sum -c - >/dev/null && tar -C /usr/local -xzf /tmp/go.tgz
  PATH=/usr/local/go/bin:$PATH bash /matrix.sh' > "$W/matrix-3.0.13.txt" 2>&1 &
pids+=("$!"); logs+=(matrix-3.0.13.txt)
# The 4.0.3 headers build the gofips.so the images ship, for the dual test.
docker run --rm "${M[@]}" -e WOLFI_PACKAGES="$WOLFI_PACKAGES" -e OSSL4_HEADERS="$OSSL4_HEADERS" "$WOLFI_IMAGE" sh -c '
  apk add -q --no-cache $WOLFI_PACKAGES >/dev/null 2>&1 || { echo "apk add FAILED"; exit 1; }
  apk add -q --no-cache --root /opt/ossl4 --initdb --no-scripts --keys-dir /etc/apk/keys \
    --repositories-file /etc/apk/repositories $OSSL4_HEADERS >/dev/null 2>&1 \
    || { echo "OpenSSL 4 headers FAILED"; exit 1; }
  DUAL_OPENSSL_INCLUDE=/opt/ossl4/usr/include bash /matrix.sh' > "$W/matrix-3.6.5.txt" 2>&1 &
pids+=("$!"); logs+=(matrix-3.6.5.txt)
# Every capture must succeed: a failed one leaves records assemble.py
# could otherwise read as complete.
for i in "${!pids[@]}"; do wait "${pids[$i]}" || failed+=("${logs[$i]}"); done
[ "${#failed[@]}" = 0 ] || { echo "captures failed: ${failed[*]}" >&2; exit 1; }

say "assemble"
python3 "$HERE/assemble.py" "$W" "$REPO" "$OUTDIR"
