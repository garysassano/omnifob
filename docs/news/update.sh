#!/usr/bin/env bash
# Filters raw announcements from the news-archive repository using
# docs/news/filters.yaml and merges matching rows into docs/news/<provider>.md.
# Existing rows keep their Item, Status and Notes; an empty Blog cell is filled
# if the archive later acquires a matching blog link.
#
#   docs/news/update.sh <all|aws|cloudflare|github> [--archive <dir>] [--explain]
#
# Prints one tab-separated line per newly added row:
#   <provider>\t<date>\t<title>\t<url>
set -euo pipefail

dir="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$dir/../.." && pwd)"
filters_yaml="$dir/filters.yaml"

target="${1:?usage: update.sh <all|aws|cloudflare|github> [--archive <dir>] [--explain]}"
shift

archive="${OMNIFOB_NEWS_ARCHIVE:-$root/../news-archive}"
explain=0
while [[ $# -gt 0 ]]; do
  case "$1" in
  --archive)
    archive="${2:?--archive requires a directory path}"
    shift 2
    ;;
  --explain)
    explain=1
    shift
    ;;
  *)
    echo "unknown option: $1" >&2
    exit 2
    ;;
  esac
done

if [[ ! -d "$archive/data" ]]; then
  echo "raw archive not found at $archive/data (pass --archive <dir> or set OMNIFOB_NEWS_ARCHIVE)" >&2
  exit 1
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

yq -o json '.' "$filters_yaml" >"$tmp/filters.json"

update_provider() {
  local provider="$1"
  local file="$dir/$provider.md"
  local source
  source="$(jq -r --arg p "$provider" '.[$p].source // empty' "$tmp/filters.json")"
  if [[ -z "$source" ]]; then
    echo "unknown provider in filters.yaml: $provider" >&2
    exit 2
  fi
  if [[ ! -d "$archive/data/$source" ]]; then
    echo "archive source directory missing: $archive/data/$source" >&2
    exit 1
  fi

  # Evaluate declarative filter rules over every yearly JSONL file for this source.
  jq -c --slurpfile cfg "$tmp/filters.json" --arg p "$provider" '
    def norm_url:
      sub("^http://"; "https://")
      | sub("^https://blog\\.github\\.com/changelog/"; "https://github.blog/changelog/")
      | sub("/+$"; "");
    ($cfg[0][$p]) as $c
    | ($c.tags_include // []) as $tags
    | (if ($c.title_include | length) > 0 then "(" + ($c.title_include | join("|")) + ")" else null end) as $ti
    | (if ($c.body_include | length) > 0 then "(" + ($c.body_include | join("|")) + ")" else null end) as $bi
    | (if ($c.title_exclude | length) > 0 then "(" + ($c.title_exclude | join("|")) + ")" else null end) as $te
    | ([.tags[]? | select(IN($tags[]))] | length > 0) as $m_tag
    | ($ti != null and (.title | test($ti; "i"))) as $m_title
    | ($bi != null and ((.text // "") | test($bi; "i"))) as $m_body
    | ($te != null and (.title | test($te; "i"))) as $excluded
    | select(($m_tag or $m_title or $m_body) and ($excluded | not))
    | {
        date,
        title,
        url,
        norm_url: (.url | norm_url),
        blog: ([.links[]? | select(test($c.blog_host_pattern; "i"))] | first // ""),
        label: $c.link_label,
        reasons: (
          (if $m_tag then ["tag"] else [] end)
          + (if $m_title then ["title"] else [] end)
          + (if $m_body then ["body"] else [] end)
        )
      }
  ' "$archive/data/$source"/*.jsonl >"$tmp/matched-$provider.jsonl"

  if [[ "$explain" -eq 1 ]]; then
    jq -rs 'sort_by(.date) | reverse[] | "\(.date) | [\(.reasons | join(","))] | \(.title) | \(.url)"' "$tmp/matched-$provider.jsonl"
    return 0
  fi

  if [[ ! -f "$file" ]]; then
    echo "tracker file not found: $file" >&2
    exit 1
  fi

  local header
  header="$(awk '/^\| Date /{print NR; exit}' "$file")"
  if [[ -z "$header" ]]; then
    echo "no table header in $file" >&2
    exit 1
  fi

  head -n "$((header + 1))" "$file" >"$tmp/head-$provider.md"
  tail -n "+$((header + 2))" "$file" | { grep '^|' || true; } >"$tmp/rows-$provider.md"

  # Column-aware merge:
  # - Deduplicate strictly by column 4 (News/Changelog link URL, normalized).
  # - Preserve every existing row; fill an empty Blog cell (col 5) if the archive now has one.
  # - Append new rows as 🆕.
  jq -rs --rawfile rows "$tmp/rows-$provider.md" --arg provider "$provider" '
    def norm_url:
      sub("^http://"; "https://")
      | sub("^https://blog\\.github\\.com/changelog/"; "https://github.blog/changelog/")
      | sub("/+$"; "");
    def cell:
      gsub("\\s+"; " ") | gsub("^ | $"; "") | gsub("\\|"; "\\|");
    def split_cols:
      gsub("\\\\\\|"; "\u0001")
      | sub("^\\|"; "") | sub("\\|$"; "")
      | split("|")
      | map(gsub("\u0001"; "\\|"));
    def first_url:
      [scan("\\]\\((https?://[^)\\s]+)\\)") | .[0]] | first // "";

    (unique_by(.norm_url)) as $posts
    | ($posts | map({key: .norm_url, value: .}) | from_entries) as $post_map
    | ($rows | split("\n") | map(select(startswith("|")))) as $existing_lines
    | ($existing_lines | map(
        split_cols as $cols
        | ($cols[3] | first_url | norm_url) as $u
        | ($post_map[$u]) as $p
        | {
            norm_url: $u,
            line: (
              if ($p != null and $p.blog != "" and (($cols[4] | gsub("\\s+"; "")) == "")) then
                "| \($cols[0] | gsub("^ +| +$"; "")) | \($cols[1] | gsub("^ +| +$"; "")) | \($cols[2] | gsub("^ +| +$"; "")) | \($cols[3] | gsub("^ +| +$"; "")) | [Blog](\($p.blog)) | \($cols[5] | gsub("^ +| +$"; "")) |"
              else
                .
              end
            )
          }
      )) as $kept
    | ($kept | map(.norm_url) | map({key: ., value: true}) | from_entries) as $known
    | ($posts | map(select($known[.norm_url] | not)) | sort_by([.date, .url]) | reverse) as $added
    | {
        kept_lines: ($kept | map(.line)),
        new_lines: ($added | map("| \(.date) | \(.title | cell) | 🆕 | [\(.label)](\(.url)) | \(if .blog == "" then "" else "[Blog](\(.blog))" end) | |")),
        added_tsv: ($added | map("\($provider)\t\(.date)\t\(.title | gsub("[\t\r\n]+"; " "))\t\(.url)"))
      }
  ' "$tmp/matched-$provider.jsonl" >"$tmp/result-$provider.json"

  jq -r '.new_lines[]' "$tmp/result-$provider.json" >"$tmp/new-$provider.md"
  jq -r '.kept_lines[]' "$tmp/result-$provider.json" >"$tmp/kept-$provider.md"

  # Newest first; rows of the same day keep their order, new ones above.
  cat "$tmp/new-$provider.md" "$tmp/kept-$provider.md" | LC_ALL=C sort -s -r -t '|' -k2,2 >"$tmp/table-$provider.md"
  cat "$tmp/head-$provider.md" "$tmp/table-$provider.md" >"$file"

  jq -r '.added_tsv[]' "$tmp/result-$provider.json"
}

case "$target" in
all)
  for p in aws cloudflare github; do
    update_provider "$p"
  done
  ;;
aws | cloudflare | github)
  update_provider "$target"
  ;;
*)
  echo "unknown provider: $target" >&2
  exit 2
  ;;
esac
