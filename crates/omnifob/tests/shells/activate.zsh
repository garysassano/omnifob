# `fob activate zsh` in a clean shell; see activate.bash.
check() { if eval "$2"; then echo "ok $1"; else echo "FAIL $1"; fi; }

# Before `compinit`: the wrapper alone, without an error.
eval "$(fob activate zsh 2>/dev/null)" 2>"$HOME/eval-errors"
check quiet '[ ! -s "$HOME/eval-errors" ]'
check defined '(( ${+functions[fob]} ))'
check no-completion '(( ! ${+_comps[fob]} ))'
autoload -Uz compinit && compinit -u -d "$HOME/.zcompdump"
eval "$(fob activate zsh 2>/dev/null)" 2>"$HOME/eval-errors"
check after-compinit-quiet '[ ! -s "$HOME/eval-errors" ]'
check completion '(( ${+_comps[fob]} ))'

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
eval "$(fob activate zsh 2>/dev/null)" 2>"$HOME/eval-errors"
check broken-quiet '[ ! -s "$HOME/eval-errors" ]'
check broken-defined '(( ${+functions[fob]} && ${+_comps[fob]} ))'
check broken-use-fails '! fob use a/default/printf 2>/dev/null && [ -z "${A_TOKEN+x}" ]'
