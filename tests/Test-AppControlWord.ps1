# Windows row (auditor-3 02:04:09Z): Get-AppControlWord alone, with the value handed in. Nothing is written to the registry.
# The function is taken from install.ps1 as text, so the test runs the installer's own code, not a copy of it.
param([string]$InstallerPath = (Join-Path $PSScriptRoot '..\install.ps1'))
$ErrorActionPreference = 'Stop'
$text = Get-Content -LiteralPath $InstallerPath -Raw
$m = [regex]::Match($text, '(?ms)^function Get-AppControlWord\b.*?^\}')
if (-not $m.Success) { Write-Host "[X] Get-AppControlWord not found in $InstallerPath"; exit 2 }
Invoke-Expression $m.Value
$cases = @(
    @{ In = $null;      Want = 'none' },      # no value there
    @{ In = 'error';    Want = 'unknown' },   # cannot be read
    @{ In = 0;          Want = 'off' },
    @{ In = 1;          Want = 'on' },
    @{ In = 2;          Want = 'trying' },
    @{ In = 7;          Want = 'unknown' },   # any other number
    @{ In = 'x';        Want = 'unknown' }    # not a number
)
$failed = 0
foreach ($c in $cases) {
    $got = Get-AppControlWord $c.In
    if ($got -ne $c.Want) { $failed++; Write-Host "[X] input '$($c.In)' gave '$got', want '$($c.Want)'" }
    else { Write-Host "[OK] input '$($c.In)' -> $got" }
}
if ($failed -gt 0) { exit 1 }
Write-Host "All $($cases.Count) cases pass."
exit 0
