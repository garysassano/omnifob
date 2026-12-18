# `fob activate bash` in a clean shell. Prints one `ok` or `FAIL` line per
# check and never a value. Set by the test: CONF (a config path with
# spaces and shell metacharacters), EXPECTED (the value profile a hands
# out), BROKEN (a config that does not parse).
# shellcheck disable=SC2016 # each check is quoted for `check` to evaluate
check() { if eval "$2"; then echo "ok $1"; else echo "FAIL $1"; fi; }

eval "$(fob activate bash 2>/dev/null)" 2>"$HOME/eval-errors"
check quiet '[ ! -s "$HOME/eval-errors" ]'
check defined 'declare -F fob >/dev/null'
__fob_completer=$(complete -p fob | sed -n 's/.* -F \([^ ]*\) .*/\1/p')
COMP_WORDS=(fob sy) COMP_CWORD=1 COMP_LINE='fob sy' COMP_POINT=6
"$__fob_completer" fob sy fob 2>/dev/null
check completion '[[ " ${COMPREPLY[*]} " == *" sync"* ]]'

fob --config "$CONF" use a/default/printf 2>/dev/null
check a-set '[ "$A_TOKEN" = "$EXPECTED" ]'
check a-profile '[ "$OMNIFOB_PROFILE" = a/default/printf ]'
export OMNIFOB_CONFIG="$CONF"
fob use b/default/printf 2>/dev/null
check a-gone '[ -z "${A_TOKEN+x}" ]'
check b-set '[ "$B_TOKEN" = b-value ]'
fob unuse 2>/dev/null
check b-gone '[ -z "${B_TOKEN+x}" ] && [ -z "${OMNIFOB_PROFILE+x}" ]'
check no-injection '[ ! -e PWNED ]'

export OMNIFOB_CONFIG="$BROKEN"
eval "$(fob activate bash 2>/dev/null)" 2>"$HOME/eval-errors"
check broken-quiet '[ ! -s "$HOME/eval-errors" ]'
check broken-defined 'declare -F fob >/dev/null && complete -p fob >/dev/null'
check broken-use-fails '! fob use a/default/printf 2>/dev/null && [ -z "${A_TOKEN+x}" ]'
