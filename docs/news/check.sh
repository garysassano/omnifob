#!/usr/bin/env bash
# Validates docs/news/filters.yaml and every provider announcement table in
# docs/news/{aws,cloudflare,github}.md.
set -euo pipefail

dir="$(cd "$(dirname "$0")" && pwd)"
filters_yaml="$dir/filters.yaml"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# 1. Validate filters.yaml parses and every regex compiles in jq.
yq -o json '.' "$filters_yaml" >"$tmp/filters.json"
jq -e '
  to_entries as $entries
  | ($entries | length > 0)
    and ($entries | all(
      .value as $v
      | ($v.source | type == "string" and length > 0)
        and ($v.link_label | type == "string" and length > 0)
        and ("" | test($v.blog_host_pattern; "i") | type == "boolean")
        and (($v.title_include + $v.body_include + $v.title_exclude) | all(. as $r | ("" | test($r; "i") | type == "boolean")))
    ))
' "$tmp/filters.json" >/dev/null

# 2. Validate every tracker Markdown table.
errors=0
for provider in aws cloudflare github; do
  file="$dir/$provider.md"
  if [[ ! -f "$file" ]]; then
    echo "missing tracker file: $file" >&2
    errors=$((errors + 1))
    continue
  fi

  header="$(awk '/^\| Date \| Item \| Status \|/{print NR; exit}' "$file")"
  if [[ -z "$header" ]]; then
    echo "$file: missing expected table header '| Date | Item | Status | ...'" >&2
    errors=$((errors + 1))
    continue
  fi

  tail -n "+$((header + 2))" "$file" >"$tmp/rows-$provider.md"
  if ! jq -Rs --arg file "$file" '
    def norm_url:
      sub("^http://"; "https://")
      | sub("^https://blog\\.github\\.com/changelog/"; "https://github.blog/changelog/")
      | sub("/+$"; "");
    def split_cols:
      gsub("\\\\\\|"; "\u0001")
      | sub("^\\|"; "") | sub("\\|$"; "")
      | split("|")
      | map(gsub("\u0001"; "\\|") | gsub("^ +| +$"; ""));

    split("\n") | map(select(. != "")) | to_entries
    | map(
        (.key + 1) as $row_no
        | .value as $line
        | if ($line | startswith("|") | not) then
            {err: "\($file): table row \($row_no) does not start with |"}
          else
            ($line | split_cols) as $c
            | if ($c | length) != 6 then
                {err: "\($file): table row \($row_no) has \($c | length) columns (expected 6)"}
              elif ($c[0] | test("^[0-9]{4}-[0-9]{2}-[0-9]{2}$") | not) then
                {err: "\($file): table row \($row_no) has invalid date: \($c[0])"}
              elif ($c[2] | IN("🆕", "👀", "⬜", "✅", "➖") | not) then
                {err: "\($file): table row \($row_no) has invalid status: \($c[2])"}
              elif ([$c[3] | scan("\\]\\((https?://[^)\\s]+)\\)") | .[0]] | length) == 0 then
                {err: "\($file): table row \($row_no) has no link in column 4"}
              else
                {url: ([$c[3] | scan("\\]\\((https?://[^)\\s]+)\\)") | .[0]] | first | norm_url)}
              end
          end
      )
    | {
        row_errs: [.[] | .err // empty],
        dup_urls: ([.[] | .url // empty] | group_by(.) | map(select(length > 1) | "\(.[0]) (\(length)x)"))
      }
    | (.row_errs + (.dup_urls | map("\($file): duplicate URL: \(.)"))) as $all_errs
    | if ($all_errs | length) > 0 then
        ($all_errs[] | halt_error(1))
      else
        empty
      end
  ' "$tmp/rows-$provider.md"; then
    errors=$((errors + 1))
  fi
done

if [[ "$errors" -gt 0 ]]; then
  exit 1
fi
echo "docs/news check passed"
