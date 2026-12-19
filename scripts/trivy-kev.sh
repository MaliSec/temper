#!/usr/bin/env bash
#
# trivy-kev.sh: how many of a trivy scan's findings are on CISA's Known
# Exploited Vulnerabilities list. Trivy's results do not say; grype's
# database carries the list, so each CVE trivy reports is looked up there.
# The findings on the list are named on stderr.
#
# Usage: scripts/trivy-kev.sh <trivy.json>   (prints the count)
# Env: GRYPE (default grype), SCANNER_CONFIG (grype's configuration),
#   KEV_OUT (a file to write the listed CVE ids to, as a JSON array).
set -euo pipefail

TRIVY_JSON=${1:?usage: trivy-kev.sh <trivy.json>}
GRYPE=${GRYPE:-grype}
cfg=()
[ -z "${SCANNER_CONFIG:-}" ] || cfg=(-c "$SCANNER_CONFIG")

ids=$(jq -r '[.Results[]?.Vulnerabilities[]?.VulnerabilityID | strings | select(test("^CVE-[0-9]+-[0-9]+$"))] | unique[]' "$TRIVY_JSON") \
  || { echo "trivy-kev: cannot read $TRIVY_JSON" >&2; exit 1; }
if [ -z "$ids" ]; then
  [ -z "${KEV_OUT:-}" ] || echo '[]' > "$KEV_OUT"
  echo 0; exit 0
fi
mapfile -t cves <<<"$ids"

kev=$("$GRYPE" db search vuln "${cves[@]}" "${cfg[@]}" -o json 2>/dev/null \
  | jq -c '[.[] | select((.known_exploited // []) | length > 0) | .id] | unique') \
  || { echo "trivy-kev: looking up ${#cves[@]} CVE(s) in grype's database failed" >&2; exit 1; }

hits=$(jq -r --argjson kev "$kev" '.Results[]?.Vulnerabilities[]?
  | select(.VulnerabilityID as $v | $kev | index([$v])) | "\(.VulnerabilityID) in \(.PkgName) \(.InstalledVersion)"' "$TRIVY_JSON") \
  || { echo "trivy-kev: cannot read $TRIVY_JSON" >&2; exit 1; }
[ -z "${KEV_OUT:-}" ] || echo "$kev" > "$KEV_OUT"
found=()
[ -z "$hits" ] || mapfile -t found <<<"$hits"
for f in "${found[@]}"; do echo "trivy-kev: $f" >&2; done
echo "${#found[@]}"
