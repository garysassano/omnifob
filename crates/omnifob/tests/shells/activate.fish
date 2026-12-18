# `fob activate fish` in a clean shell; see activate.bash.
function check
    if eval $argv[2]
        echo "ok $argv[1]"
    else
        echo "FAIL $argv[1]"
    end
end

fob activate fish 2>/dev/null | source 2>$HOME/eval-errors
check quiet 'test ! -s $HOME/eval-errors'
check defined 'functions -q fob'
check completion 'complete -C "fob sy" | string match -q -r "^sync"'

fob --config $CONF use a/default/printf 2>/dev/null
check a-set 'test "$A_TOKEN" = "$EXPECTED"'
check a-profile 'test "$OMNIFOB_PROFILE" = a/default/printf'
set -gx OMNIFOB_CONFIG $CONF
fob use b/default/printf 2>/dev/null
check a-gone 'not set -q A_TOKEN'
check b-set 'test "$B_TOKEN" = b-value'
fob unuse 2>/dev/null
check b-gone 'not set -q B_TOKEN; and not set -q OMNIFOB_PROFILE'
check no-injection 'test ! -e PWNED'

set -gx OMNIFOB_CONFIG $BROKEN
fob activate fish 2>/dev/null | source 2>$HOME/eval-errors
check broken-quiet 'test ! -s $HOME/eval-errors'
check broken-defined 'functions -q fob; and complete -C "fob sy" | string match -q -r "^sync"'
check broken-use-fails 'not fob use a/default/printf 2>/dev/null; and not set -q A_TOKEN'
