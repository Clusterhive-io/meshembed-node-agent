# INSTALL-LOG-KEY, the Windows job (developer 2026-12-27). Made-up invite and the stub's made-up key. Four runs:
#   1. normal: the stub answers the installer's /healthz and the registration, then the installer fails at its handshake.
#      Wanted: ONE registration, "api_key = set" in the output.
#   2. cut: the same, but the stub's answer is cut after the whole key (an error nobody catches, after the registration).
#      Wanted: ONE registration.
#   3. early: /healthz answers 404, so the installer stops before the registration. Wanted: NO registration.
#   4. CONTROL: the installer as it was before 73471ea5 (install_before_73471ea5.ps1), normal mode. Wanted: ONE registration AND
#      the log holds a made-up secret. That is the red proof: if the old installer does not leak, this test cannot see a leak.
# Every run is checked for: the log exists and is not empty; the log shows the mask's own trace ("-InviteToken ***", the
# transcript's head line); the invite and the key, and their first 16 signs, are in neither the output nor the log (as printed
# AND with the line ends taken out). The output is made with Out-String -Width 4096.
# The job PASSES only when runs 1, 2 and 3 are clean AND the control shows the leak with one registration.
param([string]$RepoRoot = (Resolve-Path "$PSScriptRoot\..\..").Path)
$ErrorActionPreference = "Continue"
$invite = ("ab" * 32)                                  # made up
$fakeKey = "msh_node_" + ("3" * 64)                    # the stub's made-up key
$installer = Join-Path $RepoRoot "install.ps1"
$control = Join-Path $RepoRoot "tests\windows\install_before_73471ea5.ps1"

# The installer's inventory reads the machine's scheduled task "MeshEmbed Node": a run that registers leaves it, and the next run
# would go to UPGRADE mode. So every run starts and ends without that task (the runner is thrown away anyway).
function Remove-NodeTask {
    Unregister-ScheduledTask -TaskName "MeshEmbed Node" -Confirm:$false -ErrorAction SilentlyContinue
}

function Invoke-Run([string]$script, [string]$mode) {
    Remove-NodeTask
    $work = Join-Path $env:TEMP ("mesh-ilk-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $work | Out-Null
    $countFile = Join-Path $work "count.txt"
    Set-Content -Path $countFile -Value "0" -NoNewline
    $portFile = Join-Path $work "stub.port"
    $stub = Start-Process -FilePath python -ArgumentList "$RepoRoot\tests\windows\stub_backend.py", "0", $mode, $countFile -PassThru -RedirectStandardOutput $portFile -WindowStyle Hidden
    $port = ""
    for ($i = 0; $i -lt 30 -and -not $port; $i++) {                    # the stub prints its port once it listens
        Start-Sleep -Milliseconds 500
        if (Test-Path $portFile) { $port = (Get-Content $portFile -TotalCount 1 -ErrorAction SilentlyContinue | Out-String).Trim() }
    }
    if (-not $port) { return [pscustomobject]@{ Out = "the stub did not print a port"; Log = ""; Count = -1; Mode = $mode } }
    $savedProfile = $env:USERPROFILE
    $env:USERPROFILE = $work
    try {
        $raw = & powershell -NoProfile -ExecutionPolicy Bypass -File $script -InviteToken $invite -BackendUrl "http://127.0.0.1:$port" 2>&1
        $out = ($raw | Out-String -Width 4096)
    } finally {
        $env:USERPROFILE = $savedProfile
        Stop-Process -Id $stub.Id -Force -ErrorAction SilentlyContinue
        Remove-NodeTask
    }
    $log = ""
    $logPath = Join-Path $work ".meshembed\install.log"
    if (Test-Path $logPath) { $log = Get-Content $logPath -Raw }
    $count = [int](Get-Content $countFile -Raw)
    return [pscustomobject]@{ Out = $out; Log = $log; Count = $count; Mode = $mode }
}

function Show-Raw([string]$title, [string]$text) {
    # All values here are MADE UP (the invite and the stub's key), so the text is shown as the run printed it, with line numbers:
    # that is where a leak is. Nothing real is in these logs.
    $lines = $text -split "`r?`n"
    Write-Output ("---- " + $title + " (" + $lines.Count + " lines, first 60 shown) ----")
    for ($i = 0; $i -lt [Math]::Min(60, $lines.Count); $i++) { Write-Output ("  " + ($i + 1) + ": " + $lines[$i]) }
}

function Get-Problems($r, [int]$wantCount, [bool]$needKeySet) {
    $p = @()
    if ($r.Count -ne $wantCount) { $p += "the stub counted $($r.Count) registrations, not $wantCount" }
    if ($needKeySet -and -not $r.Out.Contains("api_key = set")) { $p += "the output does not say api_key = set" }
    if ($r.Log.Length -eq 0) { $p += "the log is missing or empty" }
    elseif (-not $r.Log.Contains("-InviteToken ***")) { $p += "the log does not show the mask's own trace (-InviteToken ***)" }
    $outFlat = $r.Out -replace "`r", "" -replace "`n", ""
    $logFlat = $r.Log -replace "`r", "" -replace "`n", ""
    # the whole values and their first 16 signs (a cut that leaves a prefix is a leak too), printed or with line ends taken out
    foreach ($needle in @($invite, $fakeKey, $invite.Substring(0, 16), $fakeKey.Substring(0, 16))) {
        if ($r.Out.Contains($needle) -or $outFlat.Contains($needle)) { $p += "output holds a made-up secret" }
        if ($r.Log.Contains($needle) -or $logFlat.Contains($needle)) { $p += "log holds a made-up secret" }
    }
    return ,$p
}

$normal = Invoke-Run $installer "normal"
$cut = Invoke-Run $installer "cut"
$early = Invoke-Run $installer "early"
$ctl = Invoke-Run $control "normal"
$p1 = Get-Problems $normal 1 $true
$p2 = Get-Problems $cut 1 $false
$p3 = Get-Problems $early 0 $false
$pc = Get-Problems $ctl 1 $true
Write-Output ("run normal: output bytes " + $normal.Out.Length + ", log bytes " + $normal.Log.Length + ", registrations " + $normal.Count + ", problems " + $p1.Count)
Write-Output ("run cut: output bytes " + $cut.Out.Length + ", log bytes " + $cut.Log.Length + ", registrations " + $cut.Count + ", problems " + $p2.Count)
Write-Output ("run early: output bytes " + $early.Out.Length + ", log bytes " + $early.Log.Length + ", registrations " + $early.Count + ", problems " + $p3.Count)
Write-Output ("control (before 73471ea5): output bytes " + $ctl.Out.Length + ", log bytes " + $ctl.Log.Length + ", registrations " + $ctl.Count + ", problems " + $pc.Count)
if ($p1.Count -gt 0) { Show-Raw "normal run: output" $normal.Out; Show-Raw "normal run: install.log" $normal.Log }
if ($p2.Count -gt 0) { Show-Raw "cut run: output" $cut.Out; Show-Raw "cut run: install.log" $cut.Log }
if ($p3.Count -gt 0) { Show-Raw "early run: output" $early.Out; Show-Raw "early run: install.log" $early.Log }
$p1 | ForEach-Object { Write-Output ("FAIL normal: " + $_) }
$p2 | ForEach-Object { Write-Output ("FAIL cut: " + $_) }
$p3 | ForEach-Object { Write-Output ("FAIL early: " + $_) }
# the control is the red proof: ONE registration and the log holds a made-up secret (not just any problem)
$controlSeesLeak = ($ctl.Count -eq 1) -and ($pc -contains "log holds a made-up secret")
if (-not $controlSeesLeak) { Write-Output "FAIL control: the installer before 73471ea5 did not show the leak with one registration, so this test cannot see it" }
if ($p1.Count -gt 0 -or $p2.Count -gt 0 -or $p3.Count -gt 0 -or -not $controlSeesLeak) { exit 1 }
Write-Output "PASS: normal, cut and early runs clean (registration counted where wanted, no made-up secret in the output or the log), and the control shows the leak"
exit 0
