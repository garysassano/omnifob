# `fob activate powershell` in a clean shell; see activate.bash.
function check($name, [scriptblock]$cond) {
    if (& $cond) { "ok $name" } else { "FAIL $name" }
}
function completes($line) {
    @((TabExpansion2 -inputScript $line -cursorColumn $line.Length).CompletionMatches.CompletionText)
}

fob activate powershell 2>$null | Out-String | Invoke-Expression
check defined { Test-Path Function:\fob }
check completion { (completes 'fob sy') -contains 'sync' }

fob --config $env:CONF use a/default/printf 2>$null
check a-set { $env:A_TOKEN -ceq $env:EXPECTED }
check a-profile { $env:OMNIFOB_PROFILE -ceq 'a/default/printf' }
$env:OMNIFOB_CONFIG = $env:CONF
fob use b/default/printf 2>$null
check a-gone { -not (Test-Path Env:\A_TOKEN) }
check b-set { $env:B_TOKEN -ceq 'b-value' }
fob unuse 2>$null
check b-gone { -not (Test-Path Env:\B_TOKEN) -and -not (Test-Path Env:\OMNIFOB_PROFILE) }
check no-injection { -not (Test-Path PWNED) }

$env:OMNIFOB_CONFIG = $env:BROKEN
fob activate powershell 2>$null | Out-String | Invoke-Expression
check broken-defined { (Test-Path Function:\fob) -and ((completes 'fob sy') -contains 'sync') }
fob use a/default/printf 2>$null
check broken-use-fails { $LASTEXITCODE -ne 0 -and -not (Test-Path Env:\A_TOKEN) }
