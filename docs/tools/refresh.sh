#!/usr/bin/env bash
# Prints live GitHub data for every tool listed in README.md next to it: stars,
# last push and whether it is archived. Optionally filtered by status
# (studied, to-study, reference): docs/tools/refresh.sh to-study
#
# A repository GitHub does not find is listed as missing. Any other refusal,
# such as no sign-in or a spent rate limit, would fail every row, so it stops
# the script with GitHub's message instead of listing tools as missing.
set -euo pipefail

dir="$(cd "$(dirname "$0")" && pwd)"
gh=~/.local/bin/gh
[[ -x "$gh" ]] || gh=gh
filter="${1:-}"
errors="$(mktemp)"
trap 'rm -f "$errors"' EXIT

printf '%-32s %-10s %7s  %-10s %s\n' TOOL STATUS STARS PUSHED ARCHIVED
# Table rows look like: | [name](https://github.com/owner/repo) | covers | why | status | look at |
# Biome pads the columns, so cells are split on `|` and trimmed.
awk -F'|' '
  function trim(s) { gsub(/^[[:space:]]+|[[:space:]]+$/, "", s); return s }
  $2 ~ /^[[:space:]]*\[[^]]+\]\(https:\/\/github\.com\/[^)]+\)/ {
    link = trim($2)
    name = link; sub(/^\[/, "", name); sub(/\].*$/, "", name)
    repo = link; sub(/^.*\(https:\/\/github\.com\//, "", repo); sub(/\).*$/, "", repo)
    printf "%s\t%s\t%s\n", name, repo, trim($5)
  }' "$dir/README.md" |
	while IFS=$'\t' read -r name repo status; do
		status="$(tr -d '*_' <<<"$status" | tr ' ' '-')"
		[[ -z "$filter" || "$status" == "$filter" ]] || continue
		if info="$("$gh" api "repos/$repo" --jq '[.stargazers_count, .pushed_at[:10], .archived] | @tsv' 2>"$errors")"; then
			IFS=$'\t' read -r stars pushed archived <<<"$info"
		elif grep -q '(HTTP 404)' "$errors"; then
			stars="-" pushed="missing" archived="-"
		else
			echo "refresh.sh: GitHub refused $repo: $(head -n 1 "$errors")" >&2
			if grep -qi 'rate limit' "$errors"; then
				echo "refresh.sh: the rate limit is spent; try again when it resets" >&2
			fi
			exit 1
		fi
		printf '%-32s %-10s %7s  %-10s %s\n' "${name:0:32}" "$status" "$stars" "$pushed" "$archived"
	done
