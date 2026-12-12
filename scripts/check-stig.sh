#!/usr/bin/env bash
#
# check-stig.sh: assess locally built image tars against Temper's GPOS SRG
# profile (stig/README.md).
#
# Builds the scanner image (stig/scanner, from its lockfile) and the SCAP
# datastream (stig/build.py, from DISA's SRG at the SHA-256 in
# stig/srg-source), then scans each tar (stig/scan.py). Writes the
# datastream and, per image and platform, the XCCDF results and an HTML
# report to $OUT_DIR/stig/.
#
# A failed requirement fails the check, except where its check does not
# apply to the image's tier:
#   fips-provider        images without -fips, which make no FIPS claim
#   no-shell             the shell tier and -debug variants (policy §2)
#   no-package-manager   -debug variants (policy §2)
#
# Usage:
#   ./scripts/check-stig.sh              # every $OUT_DIR/*.tar
#   ./scripts/check-stig.sh node-fips    # one image (glob)
set -euo pipefail
. "$(dirname "$0")/project.sh"
. "$TEMPER_HOME/scripts/policy-tiers.sh"

: "${OUT_DIR:=dist}"
FILTER="${1:-*}"
STIG="$TEMPER_HOME/stig"
mkdir -p "$OUT_DIR/stig"
RES=$(cd "$OUT_DIR/stig" && pwd)

case "$(uname -m)" in
  x86_64) arch=x86_64 darch=amd64 ;;
  aarch64|arm64) arch=aarch64 darch=arm64 ;;
  *) echo "unsupported host architecture $(uname -m)" >&2; exit 1 ;;
esac

# The scanner image, tagged by its config and lockfile.
tag=$(cat "$STIG/scanner/apko.yaml" "$STIG/scanner/apko.lock.json" | sha256sum | cut -c1-12)
scanner="temper-stig-scanner:$tag-$darch"
if ! docker image inspect "$scanner" >/dev/null 2>&1; then
  echo "==> building the scanner image"
  if command -v apko >/dev/null 2>&1; then apko=(apko); else apko=("$TEMPER_HOME/scripts/toolbox.sh" apko); fi
  # Not in dist/ itself, where every tar is an image to release.
  (cd "$TEMPER_HOME" && mkdir -p dist/stig-scanner && "${apko[@]}" build stig/scanner/apko.yaml "temper-stig-scanner:$tag" \
    dist/stig-scanner/scanner.tar --arch "$arch" --lockfile stig/scanner/apko.lock.json >/dev/null)
  docker load -q < "$TEMPER_HOME/dist/stig-scanner/scanner.tar" >/dev/null
  docker image inspect "$scanner" >/dev/null
fi

# DISA's SRG, checked against the pinned SHA-256.
read -r srg_url srg_sha < "$STIG/srg-source"
srg="$RES/$(basename "$srg_url")"
if ! echo "$srg_sha  $srg" | sha256sum -c --status 2>/dev/null; then
  echo "==> downloading $(basename "$srg_url")"
  curl -sSfL --retry 3 -o "$srg.part" "$srg_url"
  echo "$srg_sha  $srg.part" | sha256sum -c --status \
    || { echo "SRG download does not match the SHA-256 in stig/srg-source" >&2; exit 1; }
  mv "$srg.part" "$srg"
fi

echo "==> building the datastream"
docker run --rm --network none -u "$(id -u):$(id -g)" \
  -v "$STIG:/stig:ro" -v "$RES:/out" \
  --entrypoint /usr/bin/python3 "$scanner" -I /stig/build.py \
  "/out/$(basename "$srg")" /stig/rules.yaml /stig/checks /out

echo "==> self-test: the fips-provider check against known configurations"
docker run --rm --network none -v /scan -v "$STIG:/stig:ro" -v "$RES:/out:ro" \
  -v "$TEMPER_HOME/providers/gofips/openssl-gofips.cnf:/gofips.cnf:ro" \
  --entrypoint /usr/bin/python3 "$scanner" -I /stig/selftest.py /out/temper-gpos-oval.xml /gofips.cnf

shopt -s nullglob
tars=("$OUT_DIR"/*.tar)
shopt -u nullglob
checked=0 failed=0
for tar in "${tars[@]}"; do
  name=$(basename "$tar" .tar)
  case "$name" in $FILTER) ;; *) continue ;; esac
  checked=$((checked + 1))
  allow=()
  case "$name" in *-fips|*-fips-*) ;; *) allow+=(fips-provider) ;; esac
  if is_debug "$name"; then
    allow+=(no-shell no-package-manager)
  elif is_shell_tier "$name"; then
    allow+=(no-shell)
  fi
  dir=$(cd "$(dirname "$tar")" && pwd)
  # /scan is an anonymous volume, removed with the container.
  docker run --rm --network none -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" -v /scan \
    -v "$STIG:/stig:ro" -v "$dir:/in:ro" -v "$RES:/out" \
    --entrypoint /usr/bin/python3 "$scanner" -I /stig/scan.py \
    /out/temper-gpos-ds.xml /stig/rules.yaml "/in/$name.tar" "$name" /out "${allow[@]}" \
    || failed=$((failed + 1))
done
[ "$checked" -gt 0 ] || { echo "no image tar under $OUT_DIR/ matches '$FILTER' (nothing was checked)" >&2; exit 1; }
echo "---"
[ "$failed" = 0 ] || { echo "GPOS SRG check failed: $failed of $checked image(s)" >&2; exit 1; }
echo "GPOS SRG check passed: $checked image(s); results in $OUT_DIR/stig/"
