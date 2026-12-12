#!/usr/bin/env bash
# Fail if any private term (from the git-ignored scrub map) or a non-documentation IPv4 appears in the given paths.
# usage: tools/leakcheck.sh [path...]   (default: every file git would commit: tracked + untracked, minus .gitignore)
set -euo pipefail
MAP="$(dirname "$0")/../source/scrub-map.json"
[[ -f "$MAP" ]] || { echo "leakcheck: $MAP missing (it is private, kept out of git)"; exit 2; }
paths=("$@"); [[ ${#paths[@]} -gt 0 ]] || mapfile -t paths < <(git ls-files --cached --others --exclude-standard)
[[ ${#paths[@]} -gt 0 ]] || { echo "leakcheck: nothing to check"; exit 0; }
mapfile -t allow < <(jq -r '(.allow_paths // [])[]' "$MAP")   # files allowed to name the author, e.g. LICENSE
for a in "${allow[@]}"; do for i in "${!paths[@]}"; do [[ "${paths[$i]}" == "$a" ]] && unset 'paths[i]'; done; done
paths=("${paths[@]}")
[[ ${#paths[@]} -gt 0 ]] || { echo "leakcheck: nothing to check"; exit 0; }
terms=$(jq -r '(.replace | keys[]), (.check_only // [])[]' "$MAP")
hits=0
while IFS= read -r t; do
  if grep -rniF -- "$t" "${paths[@]}" 2>/dev/null; then hits=1; fi
done <<< "$terms"
# IPv4 not in RFC 5737 or loopback/any
if grep -rnoP '(?<![\w.\\])(?!192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|127\.0\.0\.1|0\.0\.0\.0|255\.255\.255\.255)\d{1,3}(\.\d{1,3}){3}(?![\w.])' "${paths[@]}" 2>/dev/null; then hits=1; fi
[[ $hits -eq 0 ]] && echo "leakcheck: clean" || { echo "leakcheck: LEAKS FOUND"; exit 1; }
