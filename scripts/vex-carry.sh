#!/usr/bin/env bash
#
# vex-carry.sh: extend VEX statements that have evidence (vex/evidence/) to
# the package versions the lockfiles now ship, when the source of each new
# version shows the same status. Run after a relock; the relock pull
# request's CI then runs each statement's behavioural check in the built
# images (tests/vex-checks.sh) on both architectures.
#
# It also extends them to versions that releases from the last CARRY_DAYS
# days (default 30) shipped, after the first one a statement names: a
# version whose recipe was published after the lockfiles moved past it.
# Those rest on the source alone, since no image check runs for them, so
# a not_affected statement is not extended to them. Release tags
# (YYYY.MM.DD[.N]) must be fetched; without them, the summary says so.
#
# For a new version of a package line, Wolfi's recipe for exactly that
# version (wolfi-dev/os history) gives the upstream commit it builds (the
# evidence's project: cpython or glibc) and the commits it cherry-picks.
# The statement is extended when:
#   fixed:        a fix commit in the evidence is an ancestor of that
#                 commit, or is cherry-picked;
#   affected:     no commit in its history mentions the upstream issue, and
#                 the recipe cherry-picks neither the issue nor its fix;
#   not_affected: always (it rests on the code being absent; the check in
#                 CI fails the relock if the image is vulnerable).
# Otherwise the statement is left as it is and the version is reported for
# review: a finding it would cover shows as unreviewed until then.
#
# Prints a Markdown summary. Needs gh (authenticated), git and jq.
#
# With --verify <base>, it changes nothing: it checks each fixed or
# affected statement the working tree adds since <base> (a package version
# named with a status it did not have there) against the source of that
# version, by the same rules, and fails if one does not hold. Pull requests
# run it, so a statement's fix commits are checked before it is merged.
# not_affected statements rest on their checks in the images, which CI
# runs (tests/vex-checks.sh).
#
# Usage: scripts/vex-carry.sh [--verify <base ref>]
set -euo pipefail
verify_base=""
case "${1:-}" in
  "") ;;
  --verify) verify_base=${2:?usage: vex-carry.sh [--verify <base ref>]} ;;
  *) echo "usage: vex-carry.sh [--verify <base ref>]" >&2; exit 1 ;;
esac
. "$(dirname "$0")/project.sh"
# The base is a commit of the project's repository.
[ -z "$verify_base" ] || git rev-parse -q --verify "$verify_base^{commit}" >/dev/null \
  || { echo "vex-carry: $verify_base is not a commit" >&2; exit 1; }

REGISTRY_REPO=$PROJECT_IMAGES
WOLFI="wolfi-dev/os"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Per project: the repository fetched, the repositories a Wolfi recipe may
# build it from, and how its commit messages name an issue (<n>: its number).
# An issue that is the vulnerability itself (glibc filed no bug) is searched
# for as the CVE id, which glibc's fix commits name.
declare -A source_of=(
  [cpython]=https://github.com/python/cpython
  [glibc]=https://sourceware.org/git/glibc.git
)
declare -A recipe_repos=(
  [cpython]="https://github.com/python/cpython"
  [glibc]="https://sourceware.org/git/glibc.git https://gitlab.com/gnutools/glibc.git"
)
declare -A issue_re=(
  [cpython]='gh-<n>([^0-9]|$)'
  [glibc]='(BZ|bug) ?#?<n>([^0-9]|$)'
)
for p in "${!source_of[@]}"; do
  git init -q "$work/$p"
  git -C "$work/$p" remote add origin "${source_of[$p]}"
done

carried=() review=()

# repository -> image directories (as vex-check.sh).
declare -A dirs_of
for d in images/*/; do
  n=$(basename "$d"); r=$n
  [ ! -f "$d/repo" ] || r=$(tr -d '[:space:]' < "$d/repo")
  dirs_of[$r]+="$n "
done

# shipped.tsv: <order> <tag> <repository> <package> <version> <recent> for
# each package line with evidence, in each published release, oldest first;
# <recent> is 1 for a release of the window. Older releases only find the
# first version a statement names.
mapfile -t lines < <(jq -r '.lines | keys[]' vex/evidence/*.json 2>/dev/null | sort -u)
cutoff=$(date -u -d "-${CARRY_DAYS:-30} days" +%Y.%m.%d)
# Without them, the current versions are still carried and the summary
# says the releases were not checked.
tags=() history=""
if [ -n "$verify_base" ]; then :
elif releases=$(gh release list --repo "$PROJECT_REPO" --limit 1000 --exclude-drafts --json tagName --jq '.[].tagName'); then
  mapfile -t tags < <(grep -E '^[0-9]{4}\.[0-9]{2}\.[0-9]{2}(\.[1-9][0-9]*)?$' <<<"$releases" | sort -V)
  for t in "${tags[@]}"; do
    git rev-parse -q --verify "refs/tags/$t" >/dev/null || { history="release tag $t is not fetched"; tags=(); break; }
  done
else
  history="the releases of $PROJECT_REPO could not be listed"
fi
[ -z "$history" ] || echo "::warning::vex-carry: past releases not checked: $history" >&2
: > "$work/shipped.tsv"
for i in "${!tags[@]}"; do
  t=${tags[$i]} recent=0
  [[ "$t" < "$cutoff" ]] || recent=1
  for d in $(git ls-tree --name-only "$t" images/); do
    n=$(basename "$d"); r=$n
    git cat-file -e "$t:$d/repo" 2>/dev/null && r=$(git show "$t:$d/repo" | tr -d '[:space:]')
    git cat-file -e "$t:$d/apko.lock.json" 2>/dev/null || continue
    git show "$t:$d/apko.lock.json" | jq -r --arg i "$i" --arg t "$t" --arg r "$r" --arg c "$recent" --args '
      .contents.packages[] | select(.name | IN($ARGS.positional[])) | [$i, $t, $r, .name, .version, $c] | @tsv' \
      "${lines[@]}" >> "$work/shipped.tsv"
  done
done

# candidates <doc> <package>: "<repository> <version> <tag>" for each version
# to consider: those the lockfiles ship (tag empty), then those releases
# of the window shipped after the first version a statement names for that
# repository.
candidates() {
  local doc=$1 pkg=$2 repo d
  for repo in "${!dirs_of[@]}"; do
    for d in ${dirs_of[$repo]}; do
      jq -r --arg n "$pkg" --arg r "$repo" '.contents.packages[] | select(.name == $n) | [$r, .version, ""] | @tsv' "images/$d/apko.lock.json"
    done
  done | sort -u
  awk -F'\t' -v OFS='\t' 'NR == FNR { named[$1 FS $2] = 1; next }
    $4 == pkg { if (named[$3 FS $5]) on[$3] = 1; if (on[$3] && $6 == 1 && !seen[$3 FS $5]++) print $3, $5, $2 }' pkg="$pkg" \
    <(jq -r --arg pk "pkg:apk/wolfi/$pkg@" '.statements[].products[] | (."@id" | capture("^pkg:oci/(?<r>[^?]+)").r) as $r
        | .subcomponents[]? | ."@id" | select(startswith($pk)) | [$r, ltrimstr($pk)] | @tsv' "$doc") \
    <(sort -t$'\t' -k1,1n "$work/shipped.tsv")
}

# recipe <project> <package> <version-rN>: sets r to "<wolfi commit> <upstream commit>
# <cherry-picked commits...>" from the newest wolfi-dev/os commit whose
# recipe builds exactly that version.
declare -A recipe_cache
recipe() {
  local project=$1 pkg=$2 full=$3 key="$2@$3"
  if [ -z "${recipe_cache[$key]+x}" ]; then
    local ver=${full%-r*} epoch=${full##*-r} found="" sha y v e commits repo
    for sha in $(gh api "repos/$WOLFI/commits?path=$pkg.yaml&per_page=100" --jq '.[].sha'); do
      y=$(gh api "repos/$WOLFI/contents/$pkg.yaml?ref=$sha" -H 'Accept: application/vnd.github.raw') \
        || { found="error: $pkg $full: cannot read the recipe at $WOLFI ${sha:0:8}"; break; }
      v=$(sed -nE 's/^  version: "?([^" #]+)"?.*$/\1/p' <<<"$y" | head -1)
      e=$(sed -nE 's/^  epoch: ([0-9]+).*$/\1/p' <<<"$y" | head -1)
      [ "$v" = "$ver" ] && [ "$e" = "$epoch" ] || continue
      commits=$(grep -E "^ +expected-commit: [0-9a-f]{40}$" <<<"$y" | awk '{print $2}' || true)
      [ "$(wc -w <<<"$commits")" = 1 ] || { found="error: $pkg $full: the recipe has $(wc -w <<<"$commits") expected commits"; break; }
      repo=$(sed -nE 's/^ +repository: ([^ ]+)$/\1/p' <<<"$y" | head -1)
      [[ " ${recipe_repos[$project]} " == *" $repo "* ]] \
        || { found="error: $pkg $full: the recipe builds ${repo:-no repository}, not $project"; break; }
      found="$sha $commits $(sed -nE 's#^ +[^ /]+/([0-9a-f]{40}): .*$#\1#p' <<<"$y" | tr '\n' ' ')"
      break
    done
    recipe_cache[$key]=${found:-"error: $pkg $full: no recipe in the last 100 commits of $WOLFI builds it"}
  fi
  r=${recipe_cache[$key]}
}

declare -A fetched
fetch() { # fetch <project> <commit>
  [ -n "${fetched[$1@$2]:-}" ] && return
  git -C "$work/$1" fetch -q --filter=blob:none origin "$2" || return 1
  fetched[$1@$2]=1
}
ancestor() { # ancestor <project> <commit> <of>: false if <commit> is not in the fetched history
  git -C "$work/$1" cat-file -e "$2^{commit}" 2>/dev/null \
    && git -C "$work/$1" merge-base --is-ancestor "$2" "$3"
}

# judge <status> <package> <version>: whether the source of that version
# shows <status>, by the rules above, for the current evidence (project,
# fix, upstream, grep_issue). 0: it does. 1: it does not, and reason says
# why. 2: the source could not be read (reason). Sets src and wolfi.
judge() {
  local status=$1 pkg=$2 ver=$3 f hit picks
  local -a picked=()
  reason="" src="" wolfi=""
  [ "$status" != not_affected ] || return 0
  recipe "$project" "$pkg" "$ver"
  if [[ "$r" == error:* ]]; then reason=${r#error: }; return 2; fi
  read -r wolfi src picks <<<"$r"
  read -ra picked <<<"${picks:-}"
  fetch "$project" "$src" || { reason="cannot fetch $project ${src:0:8}"; return 2; }
  case "$status" in
    fixed)
      # A fix commit counts when it is in the source and its message names the issue.
      unnamed=""
      for f in "${fix[@]}"; do
        ancestor "$project" "$f" "$src" || printf '%s\n' "${picked[@]}" | grep -qx "$f" || continue
        msg=$(git -C "$work/$project" log -1 --format=%B "$f" 2>/dev/null) \
          || { fetch "$project" "$f" && msg=$(git -C "$work/$project" log -1 --format=%B "$f"); } \
          || { reason="cannot read $project ${f:0:8}"; return 2; }
        grep -qiE "$grep_issue" <<<"$msg" && return 0
        unnamed+="${f:0:8} "
      done
      if [ -n "$unnamed" ]; then
        reason="$project ${src:0:8} (wolfi-dev/os ${wolfi:0:8}) has fix commit(s) ${unnamed% } whose message does not name $issue"
      else
        reason="Wolfi's recipe (wolfi-dev/os ${wolfi:0:8}) builds $project ${src:0:8}, which has no recorded fix commit, and cherry-picks none"
      fi
      return 1 ;;
    affected)
      hit=$(git -C "$work/$project" log -n 3 --format=%h -i -E --grep="$grep_issue" "$src") \
        || { reason="cannot read the history of $project ${src:0:8}"; return 2; }
      hit=$(printf '%s' "$hit" | tr '\n' ' ')
      for f in "${upstream[@]}" "${fix[@]}"; do
        if ancestor "$project" "$f" "$src"; then hit+="${f:0:8} "
        elif printf '%s\n' "${picked[@]}" | grep -qx "$f"; then hit+="cherry-pick ${f:0:8} "; fi
      done
      [ -n "$hit" ] || return 0
      reason="$project ${src:0:8} (wolfi-dev/os ${wolfi:0:8}) has commits for $issue: ${hit% }; the fix may have arrived"
      return 1 ;;
    *) reason="unknown status $status"; return 1 ;;
  esac
}

shopt -s nullglob
if [ -n "$verify_base" ]; then
  checked=0 bad=()
  for ev in vex/evidence/*.json; do
    cve=$(jq -r .vulnerability "$ev")
    doc="vex/$cve.json"
    issue=$(jq -r .issue "$ev")
    project=$(jq -r .project "$ev")
    [ -n "${source_of[$project]:-}" ] || { bad+=("$cve: unknown project $project"); continue; }
    # Read once and checked: a read failure inside the loops below would end them early.
    jq -e 'type == "object"' "$doc" >/dev/null 2>&1 || { bad+=("$cve: cannot read $doc"); continue; }
    rows=$(jq -r '[.statements[] | .status as $s | .products[]? | ."@id" as $p | .subcomponents[]? | ."@id"
      | capture("^pkg:apk/wolfi/(?<pkg>[^@]+)@(?<ver>.+)$") | [.pkg, $s, $p, .ver]] | unique[] | @tsv' "$doc" 2>/dev/null) \
      || { bad+=("$cve: cannot read $doc"); continue; }
    if [ "$issue" = "$cve" ]; then grep_issue="$cve([^0-9]|$)"
    else grep_issue=${issue_re[$project]//<n>/${issue#*-}}; fi
    mapfile -t upstream < <(jq -r '.upstream[]' "$ev")
    base_doc=$(git show "$verify_base:$doc" 2>/dev/null) || base_doc='{"statements": []}'
    # Each package the statements name; its fix commits come from its evidence line.
    while IFS= read -r pkg; do
      line=$(jq -c --arg p "$pkg" '.lines[$p] // empty' "$ev")
      read -ra fix <<<"$(jq -r '(.fix // []) | join(" ")' <<<"${line:-null}")"
      # Each (status, product, version) the statements give this package, new since the base.
      while IFS=$'\t' read -r status product ver; do
        jq -e --arg st "$status" --arg p "$product" --arg s "pkg:apk/wolfi/$pkg@$ver" \
          'any(.statements[]; .status == $st and any(.products[]?; ."@id" == $p and any(.subcomponents[]?; ."@id" == $s)))' <<<"$base_doc" >/dev/null && continue
        [ "$status" = fixed ] || [ "$status" = affected ] || continue
        checked=$((checked + 1))
        repo=${product#pkg:oci/}; repo=${repo%%\?*}
        [ -n "$line" ] || { bad+=("$cve: $repo $pkg $ver ($status): its evidence has no line for $pkg"); continue; }
        judge "$status" "$pkg" "$ver" || bad+=("$cve: $repo $pkg $ver ($status): $reason")
      done < <(awk -F'\t' -v p="$pkg" '$1 == p {print $2 "\t" $3 "\t" $4}' <<<"$rows")
    done < <(cut -f1 <<<"$rows" | sort -u)
  done
  echo "vex-carry --verify $verify_base: $checked new fixed or affected statement(s) checked against their source, ${#bad[@]} that do not hold"
  if [ "${#bad[@]}" -gt 0 ]; then printf -- '- %s\n' "${bad[@]}"; exit 1; fi
  exit 0
fi

for ev in vex/evidence/*.json; do
  cve=$(jq -r .vulnerability "$ev")
  doc="vex/$cve.json"
  issue=$(jq -r .issue "$ev")
  project=$(jq -r .project "$ev")
  [ -n "${source_of[$project]:-}" ] || { review+=("$cve: unknown project $project"); continue; }
  if [ "$issue" = "$cve" ]; then grep_issue="$cve([^0-9]|$)"
  else grep_issue=${issue_re[$project]//<n>/${issue#*-}}; fi
  mapfile -t upstream < <(jq -r '.upstream[]' "$ev")
  changed=false
  while IFS=$'\t' read -r pkg status fixes; do
    read -ra fix <<<"$fixes"
    # Each (repository, version) shipped that no statement covers.
    while IFS=$'\t' read -r repo ver tag; do
      sub="pkg:apk/wolfi/$pkg@$ver"
      product="pkg:oci/$repo?repository_url=$REGISTRY_REPO/$repo"
      jq -e --arg p "$product" --arg s "$sub" \
        'any(.statements[].products[]; ."@id" == $p and any(.subcomponents[]; ."@id" == $s))' "$doc" >/dev/null && continue
      # The statement with this status that names this repository and package.
      idx=$(jq --arg p "$product" --arg pk "pkg:apk/wolfi/$pkg@" --arg st "$status" \
        '[.statements | to_entries[] | select(.value.status == $st and any(.value.products[];
          ."@id" == $p and any(.subcomponents[]; ."@id" | startswith($pk)))) | .key][0] // empty' "$doc")
      [ -n "$idx" ] || { review+=("$cve $repo: $pkg $ver not carried: no $status statement names $repo and $pkg"); continue; }
      ok=false reason="" src="" past=${tag:+; shipped by $tag, source only}
      if [ "$status" = not_affected ] && [ -n "$tag" ]; then
        review+=("$cve $repo: $pkg $ver not carried (not_affected): shipped by $tag only, which no image check covers")
        continue
      fi
      judge "$status" "$pkg" "$ver" && ok=true || case $? in
        2) review+=("$cve $pkg $ver${tag:+ (shipped by $tag)}: $reason"); continue ;;
      esac
      if $ok; then
        jq --argjson i "$idx" --arg p "$product" --arg s "$sub" \
          '(.statements[$i].products[] | select(."@id" == $p) | .subcomponents) += [{"@id": $s}]' "$doc" > "$work/doc.json"
        mv "$work/doc.json" "$doc"
        changed=true
        carried+=("$cve $repo: $pkg $ver ($status${src:+; $project ${src:0:8}}$past)")
      else
        review+=("$cve $repo: $pkg $ver not carried ($status${tag:+; shipped by $tag}): $reason")
      fi
    done < <(candidates "$doc" "$pkg" | awk -F'\t' '!seen[$1 FS $2]++')
  done < <(jq -r '.lines | to_entries[] | [.key, .value.status, ((.value.fix // []) | join(" "))] | @tsv' "$ev")
  if $changed; then
    jq --arg ts "$(date -u +%Y-%m-%dT%H:%M:%SZ)" '.version += 1 | .timestamp = $ts' "$doc" > "$work/doc.json"
    mv "$work/doc.json" "$doc"
  fi
done

echo "### VEX statements"
echo
if [ "${#carried[@]}" = 0 ] && [ "${#review[@]}" = 0 ] && [ -z "$history" ]; then
  echo "Every statement with evidence covers the versions this relock ships."
fi
if [ -n "$history" ]; then
  echo "**Past releases not checked:** $history. Versions only they shipped wait for the next run."
  echo
fi
if [ "${#carried[@]}" -gt 0 ]; then
  echo "Extended to the new versions (the behavioural checks run in this PR's CI):"
  echo
  printf -- '- %s\n' "${carried[@]}"
  echo
fi
if [ "${#review[@]}" -gt 0 ]; then
  echo "**Needs review** (not extended; the findings show as unreviewed until then):"
  echo
  printf -- '- %s\n' "${review[@]}"
fi
