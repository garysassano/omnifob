#!/usr/bin/env bash
# Runs refresh.sh against a fake gh: a found, a missing and a rate-limited
# repository, and gh without a sign-in. A missing repository is listed; the
# others stop the script with GitHub's message.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
mkdir -p "$scratch/tools" "$scratch/bin" "$scratch/home"
cp "$here/refresh.sh" "$scratch/tools/"

cat >"$scratch/bin/gh" <<'GH'
#!/usr/bin/env bash
case "$2" in
repos/acme/found) printf '12\t2026-12-01\tfalse\n' ;;
repos/acme/gone)
	echo '{"message":"Not Found","status":"404"}'
	echo 'gh: Not Found (HTTP 404)' >&2
	exit 1
	;;
repos/acme/limited)
	echo 'gh: API rate limit exceeded for user ID 1. (HTTP 403)' >&2
	exit 1
	;;
*)
	echo 'To get started with GitHub CLI, please run:  gh auth login' >&2
	exit 4
	;;
esac
GH
chmod +x "$scratch/bin/gh"

# Table rows as docs/tools/README.md writes them.
catalog() {
	{
		echo '| Tool | Covers | Why | Status | Look at |'
		echo '| --- | --- | --- | --- | --- |'
		for repo in "$@"; do
			echo "| [${repo#*/}](https://github.com/$repo) | x | y | **studied** | z |"
		done
	} >"$scratch/tools/README.md"
}

# Runs the copy with the fake gh first on PATH and no ~/.local/bin/gh.
refresh() {
	HOME="$scratch/home" PATH="$scratch/bin:$PATH" "$scratch/tools/refresh.sh" >"$scratch/out" 2>"$scratch/err"
}

fail() {
	echo "refresh.test.sh: $1" >&2
	echo "--- stdout" >&2
	cat "$scratch/out" >&2
	echo "--- stderr" >&2
	cat "$scratch/err" >&2
	exit 1
}

catalog acme/found acme/gone
refresh || fail "found and missing repositories should succeed"
grep -Eq '^found +studied +12  2026-12-01 false$' "$scratch/out" || fail "found row"
grep -Eq '^gone +studied +-  missing +-$' "$scratch/out" || fail "missing row"

catalog acme/found acme/limited acme/gone
if refresh; then fail "a rate limit should stop the script"; fi
grep -q 'GitHub refused acme/limited: gh: API rate limit exceeded' "$scratch/err" || fail "rate limit message"
grep -q 'the rate limit is spent' "$scratch/err" || fail "rate limit hint"
if grep -q '^gone' "$scratch/out"; then fail "rows after a refusal"; fi

catalog acme/other
if refresh; then fail "no sign-in should stop the script"; fi
grep -q 'GitHub refused acme/other: To get started with GitHub CLI' "$scratch/err" || fail "sign-in message"
if grep -q 'rate limit' "$scratch/err"; then fail "a rate limit hint without one"; fi

echo "refresh.test.sh: ok"
