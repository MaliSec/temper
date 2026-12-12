# shellcheck shell=bash
# policy-tiers.sh: the image tiers policy/security-policy.md §2 exempts,
# sourced by check-policy.sh and check-stig.sh (from the project directory).

# Debug variants are exempt from the no-shell and no-apk checks but still
# checked for setuid and run-as.
is_debug() { case "$1" in *-debug) return 0 ;; *) return 1 ;; esac; }

# Images that ship a shell by design. An older version line
# (images/node-builder-24) is in its repository's tier.
is_shell_tier() {
  local r="$1"
  [ -f "images/$1/repo" ] && r=$(tr -d '[:space:]' < "images/$1/repo")
  case "$r" in base-shell|base-glibc-dev|go-builder|node-builder|rust-builder) return 0 ;; *) return 1 ;; esac
}
