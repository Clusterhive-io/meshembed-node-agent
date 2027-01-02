# MeshEmbed Node - Windows installer (PowerShell 5.1+) v2
# Usage: .\install.ps1 -InviteToken <64-hex-token>
#
# v2 changes (2026-05-19):
# - Numbered steps with explicit [OK] / [X] outcome per step.
# - Pre-flight validation (token format, Python, outbound HTTPS, admin).
# - Idempotent re-runs: if .env already exists and is healthy, reuse it.
# - Auto-Force on hardware-already-registered conflicts (with a hint).
# - **Post-install handshake**: synthesises a /register_node call with the
#   new credentials and waits for a 200 OK before declaring success. If
#   the daemon's keys can talk to the backend, the daemon will too.
# - Full transcript captured to $env:USERPROFILE\.meshembed\install.log
#   so any failure can be diagnosed without re-running.

param(
    [string]$InviteToken  = $env:INVITE_TOKEN,
    [string]$BackendUrl   = $(if ($env:MESHEMBED_BACKEND) { $env:MESHEMBED_BACKEND } else { "https://meshembed.clusterhive.io" }),
    [string]$NodeId       = $env:MESHEMBED_NODE_ID,
    [switch]$Force,
    # Enrol a NEW node instead of re-establishing the existing one on this
    # hardware. Mirrors FRESH_NODE=1 in install.sh / install-mac.sh.
    [switch]$Fresh,
    [switch]$NoVerify     # skip the handshake (for offline testing only)
)

# --- Production guard rail (ROGUE_LAB ISSUE A) ------------------------------
# BackendUrl defaults to production when unset -- correct for the documented
# operator one-liner, dangerous for test/lab installs where a forgotten backend
# silently enrolls the box onto PRODUCTION. Test harnesses set
# MESHEMBED_REFUSE_PROD=1 once and any prod-bound install then aborts.
$IsProdBackend = ($BackendUrl -like "*meshembed.clusterhive.io*") -and ($BackendUrl -notlike "*sandbox*")
if ($env:MESHEMBED_REFUSE_PROD -eq "1" -and $IsProdBackend) {
    Write-Error "REFUSING TO INSTALL: backend resolves to PRODUCTION ($BackendUrl). MESHEMBED_REFUSE_PROD=1 is set, so this looks like a test install. Set -BackendUrl / MESHEMBED_BACKEND explicitly, e.g. https://sandbox-meshembed.clusterhive.io"
    exit 2
}


Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# --- Output helpers ----------------------------------------------------
$TOTAL_STEPS = 10
$script:currentStep = 0
$script:state = @{
    pythonReady = $false
    pipInstalled = $false
    registered = $false
    node_id = $null
    api_key = $null
    config_dir = $null
    env_written = $false
    task_created = $false
    daemon_started = $false
    verified = $false
}

function Step($name) {
    $script:currentStep++
    Write-Host ""
    Write-Host ("[Step {0}/{1}] {2}" -f $script:currentStep, $TOTAL_STEPS, $name) -ForegroundColor Cyan
}
function Ok    { Write-Host "  [OK] $args" -ForegroundColor Green }
function Info  { Write-Host "  * $args" -ForegroundColor Gray }

# --- BEGIN WINDOWS RUNTIME HELPERS (developer2, 2026-12-31; auditor MAIN 19:42:51Z) ---
# The Windows cure: Microsoft's Visual C++ runtime, the secure folder for a downloaded installer, and the reading of the
# register answer. Called by the flow below: the runtime step, the self-check retry, and the register answer.
$script:VcRuntimeFiles = @('vcruntime140.dll', 'vcruntime140_1.dll', 'msvcp140.dll')

function Test-VcRuntimePresent {
    # A quick look only: the three files are there. The truth is the self-check that really loads torch.
    $sys = Join-Path $env:SystemRoot 'System32'
    foreach ($f in $script:VcRuntimeFiles) {
        if (-not (Test-Path -LiteralPath (Join-Path $sys $f))) { return $false }
    }
    return $true
}

function Test-IsAdministrator {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Set-AdminsOnlyAcl([string]$path) {
    # Administrators and SYSTEM only, inherited by what lies in it; nothing else may rename or remove inside.
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in @('S-1-5-32-544', 'S-1-5-18')) {          # Administrators, SYSTEM
        $who = New-Object System.Security.Principal.SecurityIdentifier($sid)
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($who, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $path -AclObject $acl
}

function New-AdminsOnlyFolder {
    # A new folder with a random name made straight in $env:ProgramData, and no shared base folder: a base made first by
    # another account would keep that account as owner, who could give itself the rights back (auditor MAIN 22:06:42Z).
    # The folder is administrators-only. The file is checked and started only inside it; the folder goes afterwards by its
    # exact path.
    # NEVER ProgramData\MeshEmbed itself: the owner's pause mark lives there (auditor MAIN 20:04:25Z point 2)
    $name = 'vc-' + [guid]::NewGuid().ToString('N')
    $dir = Join-Path $env:ProgramData $name
    New-Item -ItemType Directory -Path $dir -ErrorAction Stop | Out-Null
    Set-AdminsOnlyAcl $dir
    # auditor bis (12:2x Z): the folder is open to every account between New-Item and the rights; it must be EMPTY once
    # the rights are set, else it is refused (nothing is read from it, nothing is started from it)
    if ((Get-ChildItem -LiteralPath $dir -Force | Measure-Object).Count -ne 0) {
        throw "the new download folder was not empty once its rights were set - refused"
    }
    return $dir
}

function Install-VcRuntime {
    param([switch]$SkipLook)
    # Returns a closed word: 'present', 'installed', 'needs_restart', 'needs_admin', 'not_installed'.
    # Order: a quick look (not the verdict); winget (its exit code into the log; "already installed, nothing newer" is not 0,
    # so it falls through to the look); else Microsoft's own file in an admins-only folder, started only with a VALID Windows
    # signature from Microsoft Corporation; else the closed word. Torch is the test that counts, after this returns.
    if (-not $SkipLook -and (Test-VcRuntimePresent)) { return 'present' }
    if (-not (Test-IsAdministrator)) { return 'needs_admin' }

    $winget = Get-Command winget -ErrorAction SilentlyContinue
    if ($winget) {
        & winget install --id Microsoft.VCRedist.2015+.x64 -e --silent --accept-source-agreements --accept-package-agreements | Out-Null
        $code = $LASTEXITCODE
        Write-Host "winget exit code: $code"
        if ($code -eq 3010) { return 'needs_restart' }
        if ($code -eq 0 -and (Test-VcRuntimePresent)) { return 'installed' }
    }

    $dir = New-AdminsOnlyFolder
    try {
        $file = Join-Path $dir 'vc_redist.x64.exe'
        Invoke-WebRequest -Uri 'https://aka.ms/vs/17/release/vc_redist.x64.exe' -OutFile $file -UseBasicParsing
        $sig = Get-AuthenticodeSignature -LiteralPath $file
        if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch '(^|, )O=Microsoft Corporation(,|$)') {
            Write-Host "Microsoft's file is not signed by Microsoft Corporation (status $($sig.Status)); not started."
            return 'not_installed'
        }
        $p = Start-Process -FilePath $file -ArgumentList '/install', '/quiet', '/norestart' -Wait -PassThru
        Write-Host "vc_redist exit code: $($p.ExitCode)"
        if ($p.ExitCode -eq 3010) { return 'needs_restart' }
        if ($p.ExitCode -eq 0) { return 'installed' }
    } catch {
        Write-Host "Could not download Microsoft's runtime file."
    } finally {
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
    }
    return 'not_installed'
}

function Get-VcRuntimeSentence {
    return "Windows needs Microsoft's Visual C++ runtime. Get it from https://aka.ms/vs/17/release/vc_redist.x64.exe, install it, then run this command again."
}

function Read-RegisterAnswer {
    # Takes the ONE line that begins with "{" (the register command keeps standard output to that line). Under
    # Set-StrictMode Latest a missing property is an error, so every field is asked for with PSObject.Properties first.
    param([string]$StdoutText)
    $lines = @($StdoutText -split "`r?`n" | Where-Object { $_.Trim() -ne '' })
    $json = $lines | Where-Object { $_.TrimStart().StartsWith('{') } | Select-Object -Last 1
    $before = ($lines | Where-Object { -not $_.TrimStart().StartsWith('{') }) -join ' '
    if (-not $json) { return @{ ok = $false; data = $null; already = $false; words = $before } }
    try { $data = $json | ConvertFrom-Json } catch { return @{ ok = $false; data = $null; already = $false; words = $before } }
    if ($data.PSObject.Properties['already_enrolled'] -and $data.already_enrolled -eq $true) {
        return @{ ok = $true; data = $data; already = $true; words = '' }
    }
    if (-not ($data.PSObject.Properties['api_key'] -and $data.api_key)) {
        return @{ ok = $false; data = $data; already = $false; words = $before }
    }
    return @{ ok = $true; data = $data; already = $false; words = '' }
}
# --- Console: QuickEdit off for this window while the installer runs (auditor MAIN 14:25:31Z point 2, INSTALLER-FREEZES-ON-A-CLICK).
# A click into a Windows console stops every program writing to it until a key is pressed. The mode is saved and put back at the
# end and on the failure path; no rights needed. Quiet when the console cannot be read (a redirected run): the install goes on.
$script:ConsoleModeSaved = $null
function Disable-InstallerQuickEdit {
    try {
        if (-not ('MeshEmbedInstall.Con' -as [type])) {
            Add-Type -Namespace 'MeshEmbedInstall' -Name 'Con' -MemberDefinition @"
[System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)] public static extern System.IntPtr GetStdHandle(int nStdHandle);
[System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)] public static extern bool GetConsoleMode(System.IntPtr h, out uint mode);
[System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)] public static extern bool SetConsoleMode(System.IntPtr h, uint mode);
"@
        }
        $h = [MeshEmbedInstall.Con]::GetStdHandle(-10)          # STD_INPUT_HANDLE
        [uint32]$mode = 0
        if (-not [MeshEmbedInstall.Con]::GetConsoleMode($h, [ref]$mode)) { return }
        $script:ConsoleModeSaved = @{ Handle = $h; Mode = $mode }
        [uint32]$quickEdit = 0x40                                # ENABLE_QUICK_EDIT_MODE
        [uint32]$extended = 0x80                                 # ENABLE_EXTENDED_FLAGS: needed for the change to take
        $new = ([uint32]$mode -band (-bnot $quickEdit)) -bor $extended
        [void][MeshEmbedInstall.Con]::SetConsoleMode($h, $new)
    } catch { }
}
function Restore-InstallerQuickEdit {
    try {
        if ($script:ConsoleModeSaved) {
            [void][MeshEmbedInstall.Con]::SetConsoleMode($script:ConsoleModeSaved.Handle, [uint32]$script:ConsoleModeSaved.Mode)
        }
    } catch { }
    $script:ConsoleModeSaved = $null
}

# --- END WINDOWS RUNTIME HELPERS ---
function Warn  { Write-Host "  [!] $args" -ForegroundColor Yellow }
# The REAL pause (DESIGN_H1 blocker 0.1; auditor P-a..P-c): an admin marker the daemon honours. P-b: this installer
# never removes or rewrites it, and while it exists it never starts the node's task.
$PauseMarker = Join-Path $env:ProgramData "MeshEmbed\node-paused"
function Test-NodePaused { return $null -ne (Get-Item -LiteralPath $PauseMarker -Force -ErrorAction SilentlyContinue) }
# AR1 phase 0: the agent host is Linux only (DESIGN_AR1 section 12); a designation here is refused, the node installs
if ($env:MESHEMBED_AGENT_HOST -eq "1") { Warn "agent host: Linux only in phase 0 (agent_host_linux_only); installing the node without it" }
if ($env:MESHEMBED_ENABLE_SERVE -eq "1") { Warn "serve: Linux root installs only (serve_linux_only); installing the node without it" }

# INSTALL-LOG-KEY (auditor 03:23:00Z): the transcript can hold the invite token, the machine's key and the server's answer.
# Masked in the file after every stop of the transcript, the whole file (an older run's log too), by value and by shape.
function Hide-LogSecrets {
    # Returns $true when the log is clean (or there is none), $false when the masking failed: then the log must not be sent.
    param([string[]]$Values = @())
    try {
        $path = "$env:USERPROFILE\.meshembed\install.log"
        if (-not (Test-Path -LiteralPath $path)) { return $true }
        $text = [System.IO.File]::ReadAllText($path)
        foreach ($v in $Values) { if ($v) { $text = $text.Replace($v, "***") } }
        $text = [regex]::Replace($text, '[a-f0-9]{64}', '***')
        [System.IO.File]::WriteAllText($path, $text)
        return $true
    } catch {
        return $false
    }
}

function FailWithDiagnostic($msg) {
    Restore-InstallerQuickEdit
    Write-Host ""
    Write-Host "  [X] FAILED at Step $($script:currentStep)/$TOTAL_STEPS" -ForegroundColor Red
    Write-Host "    $msg" -ForegroundColor Red
    Write-Host ""
    Write-Host "  State at failure:" -ForegroundColor Yellow
    # INSTALL-LOG-KEY: a fixed list of fields; the key is never printed, only whether it was set
    foreach ($k in @("registered", "verified", "node_id", "node_number")) {
        if ($script:state.ContainsKey($k)) {
            Write-Host "    ${k} = $($script:state[$k])" -ForegroundColor Yellow
        }
    }
    Write-Host ("    api_key = " + $(if ($script:state.api_key) { "set" } else { "not set" })) -ForegroundColor Yellow
    Write-Host ""
    Write-Host "  Next steps:" -ForegroundColor Yellow
    if ($script:state.registered -and -not $script:state.verified) {
        Write-Host "    1. A node was registered (N-$($script:state.node_id)) but the install did not finish."
        Write-Host "       Delete it from the operator dashboard so the next attempt can register cleanly."
    }
    Write-Host "    2. See https://meshembed.clusterhive.io/node-install-guide for common fixes."
    Write-Host ""
    if ($transcriptStarted) { try { Stop-Transcript | Out-Null } catch {} }
    $logClean = Hide-LogSecrets -Values @($InviteToken, $ApiKey)
    if ($logClean) {
        Write-Host "    3. Send the full transcript at $configDir\install.log to ops@clusterhive.io."
    } else {
        Write-Host "  The log could not be cleaned. Do not send it." -ForegroundColor Red
    }
    Write-Host ""
    exit 1
}

# INSTALL-LOG-KEY cure (auditor MAIN 20:09:42Z): the failure printer uses these before the installer has set them (a failure before
# the registration). Set-StrictMode made that a second error, so Hide-LogSecrets never ran and the invite stayed in install.log.
$ApiKey = $null
$transcriptStarted = $false
$configDir = "$env:USERPROFILE\.meshembed"

# INSTALL-LOG-KEY (auditor MAIN 10:20:28Z): an error nobody caught ends here, through the same printer and mask.
$script:inTrap = $false
trap {
    if ($script:inTrap) { exit 1 }          # an error inside the printer itself ends here, once
    $script:inTrap = $true
    FailWithDiagnostic ("unexpected error: " + $_.Exception.Message)
}

# --- Transcript capture ------------------------------------------------
$configDir = "$env:USERPROFILE\.meshembed"
$transcriptStarted = $false
try {
    New-Item -ItemType Directory -Force -Path $configDir | Out-Null
    Start-Transcript -Path "$configDir\install.log" -Append | Out-Null
    $transcriptStarted = $true
} catch {
    Write-Host "  (transcript capture failed - proceeding without it)" -ForegroundColor Yellow
}

Write-Host ""
Write-Host "================================================================" -ForegroundColor Cyan
Write-Host "  MeshEmbed Node - installer v2 ($(Get-Date -Format 'u'))" -ForegroundColor Cyan
Write-Host "================================================================" -ForegroundColor Cyan
Disable-InstallerQuickEdit
Write-Host "  If nothing moves, press Esc in this window." -ForegroundColor Yellow

# --- WIN-APP-GUARD: Smart App Control is read and said (auditor 01:59:10Z, 01:59:28Z, 02:04:06Z, 02:04:09Z).
# The value's place: HKLM\SYSTEM\CurrentControlSet\Control\CI\Policy, VerifiedAndReputablePolicyState
# (0 Off, 1 Enforce, 2 Evaluation: the maker's own App Control page). This installer NEVER writes the value.
# An UPDATE of a member that works is never stopped: it is the proof that the parts load there; it gets one line.
$SAC_POLICY_KEY   = 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy'
$SAC_POLICY_VALUE = 'VerifiedAndReputablePolicyState'
function Read-AppControlRaw {
    # $null = the key or the value is not there (word none); 'error' = it cannot be read (word unknown); else the value.
    try {
        $item = Get-ItemProperty -Path $SAC_POLICY_KEY -Name $SAC_POLICY_VALUE -ErrorAction Stop
        return $item.$SAC_POLICY_VALUE
    } catch [System.Management.Automation.ItemNotFoundException] {
        return $null
    } catch [System.Management.Automation.PSArgumentException] {
        return $null
    } catch {
        return 'error'
    }
}
function Get-AppControlWord($raw) {
    if ($null -eq $raw) { return 'none' }
    if (($raw -is [string]) -and ($raw -eq 'error')) { return 'unknown' }
    try { $n = [int]$raw } catch { return 'unknown' }
    switch ($n) {
        0 { return 'off' }
        1 { return 'on' }
        2 { return 'trying' }
        default { return 'unknown' }
    }
}
$script:AppControlWord = 'unknown'     # the one word, for the machine's own report: off, on, trying, none, unknown
function Invoke-AppControlCheck([bool]$isUpdate) {
    $script:AppControlWord = Get-AppControlWord (Read-AppControlRaw)
    switch ($script:AppControlWord) {
        'on' {
            if ($isUpdate) {
                Warn "Smart App Control is switched on. This computer works today; if it stops after an update, this may be why."
            } else {
                FailWithDiagnostic "Smart App Control is switched on on this computer. It blocks parts of MeshEmbed today, so this computer cannot join yet. Nothing was installed. Please do not switch the protection off for us."
            }
        }
        'trying' {
            Warn "Windows is still deciding whether to switch Smart App Control on. If it does, this computer may stop working for MeshEmbed."
        }
        'unknown' {
            Warn "The Smart App Control state could not be read; going on."
        }
        default { }
    }
}

# --- Step 1: Pre-flight -----------------------------------------------
Step "Pre-flight checks"

# Upgrade detection FIRST — an update must NEVER prompt for a token or
# re-register; that risks creating a DUPLICATE node. Mirrors install.sh
# UPGRADE_ONLY. This box counts as already-enrolled if its .env has creds, OR
# the OTA self-update passed them via env (headless), OR the scheduled task
# already exists. -Force opts into a deliberate fresh / second node.
$envFile = "$configDir\.env"
$existingNodeId = $null
$existingApiKey = $null
$envText0 = ""   # always defined (StrictMode); Step 6 reuses it to keep the keypair
if (Test-Path $envFile) {
    $envText0 = Get-Content $envFile -Raw -ErrorAction SilentlyContinue
    if ($envText0 -match 'MESHEMBED_NODE_ID=([^\r\n]+)')      { $existingNodeId = $matches[1].Trim() }
    if ($envText0 -match 'MESHEMBED_NODE_API_KEY=([^\r\n]+)') { $existingApiKey = $matches[1].Trim() }
}
if (-not $existingApiKey -and $env:MESHEMBED_NODE_API_KEY) { $existingApiKey = $env:MESHEMBED_NODE_API_KEY }
if (-not $existingNodeId  -and $env:MESHEMBED_NODE_ID)     { $existingNodeId  = $env:MESHEMBED_NODE_ID }
$existingTask = Get-ScheduledTask -TaskName 'MeshEmbed Node' -ErrorAction SilentlyContinue
$UpgradeOnly = $false
if (-not $Force -and ((($existingNodeId) -and ($existingApiKey)) -or $existingTask)) {
    $UpgradeOnly = $true
}

Invoke-AppControlCheck -isUpdate $UpgradeOnly     # before any token is asked for and before any download

# Token format — only required for a FRESH enrollment (never on an upgrade).
if ($UpgradeOnly) {
    Info "Existing enrollment detected -> UPGRADE mode: no invite token, no re-register (prevents duplicate nodes). Pass -Force for a deliberate fresh/second node."
} else {
    if (-not $InviteToken) {
        $InviteToken = Read-Host "Invite token (64-hex from the operator dashboard)"
    }
    if (-not ($InviteToken -match '^[a-f0-9]{64}$')) {
        FailWithDiagnostic "Invite token must be exactly 64 lowercase hex characters. Got a token of length $($InviteToken.Length) (the token itself is not printed). Generate a fresh token from the operator dashboard and pass it as -InviteToken."
    }
    Ok "Token format valid (64 hex chars)"
}

# Backend URL well-formed
if (-not ($BackendUrl -match '^https?://[^/]+/?$')) {
    FailWithDiagnostic "BackendUrl must look like 'https://host[/]'. Got: '$BackendUrl'."
}
$BackendUrl = $BackendUrl.TrimEnd('/')
Ok "Backend URL: $BackendUrl"

# Network reachability
try {
    # INSTALLER-HEALTH-ACCEPTS-ANY-PAGE (auditor MAIN 15:38:46Z): the answer must be exactly "ok", and no redirect is followed.
    # PowerShell 5.1 (Dell 3, 15:56Z): without SilentlyContinue a login page's 302 is a plain error with no Response; with it the
    # 302 comes back here. PowerShell 7 raises for a redirect: the catch below keeps that case.
    $health = Invoke-WebRequest -Uri "$BackendUrl/healthz" -UseBasicParsing -TimeoutSec 10 -MaximumRedirection 0 -ErrorAction SilentlyContinue
    if ($null -eq $health) {
        FailWithDiagnostic "Could not reach $BackendUrl/healthz. Check internet connection or firewall."
    }
    if ($health.StatusCode -ne 200 -or ([string]$health.Content).Trim() -cne 'ok') {
        FailWithDiagnostic "Something between this computer and MeshEmbed answers in its place, a login page or a filter, for example. $BackendUrl/healthz did not answer ok (HTTP $($health.StatusCode))."
    }
} catch {
    $code = 0
    try { $code = [int]$_.Exception.Response.StatusCode } catch { }
    if ($code -ge 300 -and $code -lt 400) {
        FailWithDiagnostic "Something between this computer and MeshEmbed answers in its place, a login page or a filter, for example. $BackendUrl/healthz answered with a redirect (HTTP $code); nothing was sent on."
    }
    FailWithDiagnostic "Could not reach $BackendUrl/healthz. ($($_.Exception.Message)). Check internet connection or firewall."
}
Ok "Backend reachable (/healthz -> 200)"

# Disk space (~5 GB free needed for torch + sentence-transformers)
$drive = (Get-Item $env:USERPROFILE).PSDrive
$freeGB = [math]::Round($drive.Free / 1GB, 1)
if ($freeGB -lt 5) {
    Warn "Only $freeGB GB free on $($drive.Name): - torch + sentence-transformers need ~3 GB to install."
} else {
    Ok "Disk space OK ($freeGB GB free on $($drive.Name):)"
}

# --- Step 2: Python ---------------------------------------------------
Step "Python 3.10+ available"

function TryInstallPythonViaWinget {
    Write-Host "  * No Python found. Attempting silent install via winget..." -ForegroundColor Gray
    try {
        $null = & winget --version 2>&1
        if ($LASTEXITCODE -ne 0) { return $false }
    } catch { return $false }
    # NB: NO `2>&1 | ForEach-Object` - strict-mode PS turns native-cmd
    # stderr into NativeCommandError when piped. winget writes progress
    # info to stderr; that would crash the script. Print natively
    # instead.
    & winget install --id Python.Python.3.12 -e --silent `
        --accept-source-agreements --accept-package-agreements `
        --scope user
    if ($LASTEXITCODE -ne 0) { return $false }
    $env:PATH = `
        [System.Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + `
        [System.Environment]::GetEnvironmentVariable("Path", "User")
    return $true
}

$pyver = $null
try { $pyver = & python --version 2>&1 } catch { }
if (-not $pyver -or $pyver -notmatch "3\.(1[0-9]|[2-9]\d)") {
    if (TryInstallPythonViaWinget) {
        try { $pyver = & python --version 2>&1 } catch { }
    }
}
if (-not $pyver -or $pyver -notmatch "3\.(1[0-9]|[2-9]\d)") {
    FailWithDiagnostic "Python 3.10+ not found and winget auto-install failed. Install Python 3.12 from https://www.python.org/downloads/ (tick 'Add python.exe to PATH'), then run this command again."
}
$script:state.pythonReady = $true
Ok "$pyver"

# --- Step 3: Inventory existing install (idempotency) -----------------
# Upgrade detection already ran in pre-flight ($UpgradeOnly + $existingNodeId/
# $existingApiKey). Decide register-vs-skip from it — never re-register an
# already-enrolled box (that creates a duplicate node).
Step "Inventory existing install"

$skipPipInstall = $false
if ($UpgradeOnly -and $existingNodeId -and $existingApiKey) {
    Info "Found existing install: NODE_ID=$existingNodeId. Upgrading in place (no re-register)."
    $NodeId = $existingNodeId
    $ApiKey = $existingApiKey
    $script:state.registered = $true
    $script:state.node_id = $NodeId
    $script:state.api_key = $ApiKey
    $script:state.env_written = $true
    $skipRegister = $true
} elseif ($UpgradeOnly) {
    # Enrolled (scheduled task present) but credentials are missing from .env /
    # env. Re-registering would mint a DUPLICATE node, so refuse and tell the
    # operator how to recover instead.
    FailWithDiagnostic "This machine has a MeshEmbed task but no saved credentials ($envFile). To avoid creating a duplicate node, restore the .env, or delete the node from the operator dashboard and re-run with -Force for a clean re-enroll."
} else {
    Ok "Clean install path"
    $skipRegister = $false
}

# --- Step 4: Install meshembed-node package ---------------------------
Step "Install meshembed-node Python package"

# The interpreter the node runs on. A self-update verifies with it, installs into it and
# checks the result in it: `python` on PATH need not be the one the scheduled task runs,
# and the daemon re-checks its OWN interpreter after we exit. vN+ daemons pass it
# (MESHEMBED_DAEMON_PYTHON); older ones do not (operator 2026-10-04: updates need zero
# user steps), so take the process that launched this script -- the daemon runs
# `powershell -File <installer>` -- if that interpreter imports meshembed_node. Otherwise
# `python`, as before. The probes print nothing (strict-mode PS and native stderr).
# 0.3.88 (Windows self-update, DESIGN_WIN_SELFUPDATE_PYTHONW Rev 2, WS-1/WS-3): the daemon runs under pythonw.exe (GUI subsystem). PowerShell's call
# operator does not wait for a GUI-subsystem program and leaves $LASTEXITCODE stale, so every `& $NodePython ...` below would be unreliable (v0.3.87
# self-update on 160: the verify helper was deleted before pythonw opened it). The SAME interpreter's console twin sits beside it: python.exe (same
# site-packages). Resolve it BEFORE any call. No sibling = refuse with a closed word; never continue with pythonw.
function Resolve-ConsoleInterpreter {
    param([string]$Exe)
    if ((Split-Path $Exe -Leaf) -ieq "pythonw.exe") {
        $sib = Join-Path (Split-Path -Parent $Exe) "python.exe"
        if (Test-Path -LiteralPath $sib) { return $sib }
        return ""
    }
    return $Exe
}
$NodePython = "python"
if ($env:MESHEMBED_DAEMON_PYTHON -and (Test-Path $env:MESHEMBED_DAEMON_PYTHON)) {
    $consoleExe = Resolve-ConsoleInterpreter $env:MESHEMBED_DAEMON_PYTHON
    if (-not $consoleExe) { throw "console_interpreter_missing: the daemon runs $env:MESHEMBED_DAEMON_PYTHON and no python.exe sits beside it - aborting install" }
    $NodePython = $consoleExe
    if ($consoleExe -ne $env:MESHEMBED_DAEMON_PYTHON) { Info "Self-update: using console interpreter $consoleExe" }
} elseif ($env:MESHEMBED_PACKAGE_URL) {
    $parentExe = $null
    try {
        $parentPid = (Get-CimInstance Win32_Process -Filter "ProcessId=$PID" -ErrorAction Stop).ParentProcessId
        $parentExe = (Get-CimInstance Win32_Process -Filter "ProcessId=$parentPid" -ErrorAction Stop).ExecutablePath
    } catch { }
    if ($parentExe -and ((Split-Path $parentExe -Leaf) -like "python*.exe")) {
        $consoleExe = Resolve-ConsoleInterpreter $parentExe
        if (-not $consoleExe) { throw "console_interpreter_missing: the daemon runs $parentExe and no python.exe sits beside it - aborting install" }
        try {
            & $consoleExe -c "import importlib.util,sys; sys.exit(0 if importlib.util.find_spec('meshembed_node') else 1)"
            if ($LASTEXITCODE -eq 0) {
                $NodePython = $consoleExe
                if ($consoleExe -ne $parentExe) { Info "Self-update: using console interpreter $consoleExe" }
            }
        } catch { }
    }
}
if ($NodePython -ne "python") { Info "Self-update: the daemon runs $NodePython" }

# The daemon's OTA path sets MESHEMBED_PACKAGE_URL and MESHEMBED_RELEASE_TAG
# (worker._perform_self_update). This script used to read only
# MESHEMBED_PACKAGE_SOURCE -- a name no caller has ever set -- so every Windows
# self-update silently ignored the tag it was told to install and re-installed
# whatever literal happened to be hardcoded below. That literal sat at v0.3.40
# from v0.3.41 through v0.3.44, so Windows nodes "updated" to the version they
# were already on, forever, with no error. PACKAGE_SOURCE is kept as an alias so
# a node still running an older daemon keeps working.
# Fallback only for a bare `irm | iex` install; OTA passes MESHEMBED_RELEASE_TAG.
$ReleaseTag = if ($env:MESHEMBED_RELEASE_TAG) { $env:MESHEMBED_RELEASE_TAG } else { "v0.3.97" }
$PackageSource = if ($env:MESHEMBED_PACKAGE_URL) {
    $env:MESHEMBED_PACKAGE_URL
} elseif ($env:MESHEMBED_PACKAGE_SOURCE) {
    $env:MESHEMBED_PACKAGE_SOURCE
} else {
    "https://github.com/Clusterhive-io/meshembed-node-agent/archive/refs/tags/$($ReleaseTag).tar.gz"
}
Info "Source: $PackageSource"
# What pip actually installs from. Defaults to $PackageSource but the tarball
# binding below swaps in a verified LOCAL copy, while $PackageSource stays the
# canonical URL the post-install version guard derives the expected version from.
$PipSource = $PackageSource

# --- Verify release signature -------------------------------------------
# Windows had NO verification at all, same as install.sh. Fail-closed once
# published: a missing SHA256SUMS warns, a present-but-invalid one aborts.
# SHA256SUMS is not published yet (measured 404 at v0.3.49/v0.3.50), so making
# it mandatory today would break every install. See docs/RELEASE_SIGNING_STATE.md.
# Releases from v0.3.66 on publish a signed SHA256SUMS listing the tarball: for those a
# missing SHA256SUMS or an unlisted tarball aborts (auditor 2026-10-04). Only an explicitly
# older tag keeps warn-and-continue; an unparseable tag counts as new (fails closed).
$SumsRequired = $true
try { $SumsRequired = ([version]($ReleaseTag.TrimStart("v")) -ge [version]"0.3.66") } catch { $SumsRequired = $true }
# MESHEMBED_RELEASE_PUBKEY_OVERRIDE is a TEST hook, honoured ONLY under MESHEMBED_INSTALLER_TEST_MODE=1 (auditor
# 2026-10-23 18:39Z, K-2); on a real install it is ignored.
if ($env:MESHEMBED_RELEASE_PUBKEY_OVERRIDE -and $env:MESHEMBED_INSTALLER_TEST_MODE -ne '1') {
    Write-Host "[meshembed] MESHEMBED_RELEASE_PUBKEY_OVERRIDE ignored (honoured only with MESHEMBED_INSTALLER_TEST_MODE=1)"
}
$ReleasePubKeyHex = if ($env:MESHEMBED_INSTALLER_TEST_MODE -eq '1' -and $env:MESHEMBED_RELEASE_PUBKEY_OVERRIDE) {
    Write-Host "[meshembed] TEST MODE: release key override in use (never on a real install)"
    $env:MESHEMBED_RELEASE_PUBKEY_OVERRIDE
} else {
    # Pinned release keys, space-separated (H6 rotation 2026-10-05: a138d7d0cf3d361a = old, f36c830ffd678cf4 = new).
    "110ca603f1b4d850b5a956fbe34a9f4ba21e271afd10cb02baef6cf242236408 6c25a6c5349bf71046b575e75fabaa220ab3e67a0706963896093b0eef11b248"
}
# Also during a SELF-UPDATE (auditor 2026-10-04): the code a self-update installs is bound
# to the signed SHA256SUMS like a first install's, verified with the daemon's own Python.
if ($ReleasePubKeyHex) {
    # SHA256SUMS lives in the tag's RELEASE ASSETS (attached after tagging; a
    # file in the tag's tree would change the tarball bytes it hashes -- the
    # circularity that kept it unpublished, docs/RELEASE_SIGNING_STATE.md).
    # Trust is the ed25519 signature over the SUMS, never the URL. The
    # tag-tree URL stays as fallback for tags that predate asset publishing.
    $SumsAssetUrl = "https://github.com/Clusterhive-io/meshembed-node-agent/releases/download/$($ReleaseTag)/SHA256SUMS"
    $SumsTreeUrl  = "https://raw.githubusercontent.com/Clusterhive-io/meshembed-node-agent/refs/tags/$($ReleaseTag)/SHA256SUMS"
    $SumsPath = Join-Path $env:TEMP "meshembed-SHA256SUMS"
    $SigPath  = "$SumsPath.sig"
    try {
        $SumsUrl = $null
        try {
            Invoke-WebRequest -Uri $SumsAssetUrl -OutFile $SumsPath -UseBasicParsing -ErrorAction Stop
            $SumsUrl = $SumsAssetUrl
        } catch {
            Invoke-WebRequest -Uri $SumsTreeUrl -OutFile $SumsPath -UseBasicParsing -ErrorAction Stop
            $SumsUrl = $SumsTreeUrl
        }
        try {
            Invoke-WebRequest -Uri "$SumsUrl.sig" -OutFile $SigPath -UseBasicParsing -ErrorAction Stop
        } catch {
            throw "SHA256SUMS published but SHA256SUMS.sig missing - refusing to install unverified code"
        }
        # Verify the SHA256SUMS ed25519 signature against the pinned release key,
        # then bind the tarball to it -- full parity with install.sh. The base
        # interpreter has no `cryptography` yet (it arrives with meshembed-node at
        # pip-install time below), so pull it first; it is a hard dependency of
        # the package anyway, so a node that cannot get it cannot run regardless.
        # NOT piped -- pip's stderr notice crashes strict-mode PS when piped (see
        # TryInstallPythonViaWinget).
        # A self-update verifies with the daemon's own interpreter ($NodePython), which has
        # `cryptography`; a first install uses the base python and fetches it. Wheels only, a
        # bounded range, and only when missing (the probe prints nothing -- strict-mode PS).
        $VerifyPython = $NodePython
        & $VerifyPython -c "import importlib.util,sys; sys.exit(0 if importlib.util.find_spec('cryptography') else 1)"
        if ($LASTEXITCODE -ne 0) {
            & $VerifyPython -m pip install --quiet --disable-pip-version-check --only-binary=:all: "cryptography>=50,<52"
            if ($LASTEXITCODE -ne 0) { throw "could not install cryptography to verify the release signature - aborting install" }
        }
        $verifyPy = Join-Path $env:TEMP "meshembed_verify_sums.py"
@'
import sys, hashlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
sums, sig, pub_hex = sys.argv[1], sys.argv[2], sys.argv[3]
# SHA256SUMS.sig is the line sign-release.py writes (meshembed_node.release_verify):
# "meshembed-relsig-v1 <key_id> <signature hex>", key_id = sha256(pubkey)[:16]. Reading
# the file as a raw signature could never verify (found 2026-10-04: every installer check
# of a published SHA256SUMS failed since v0.3.66).
# Several pinned keys (H6 rotation, 2026-10-05): space- or comma-separated hex; the
# line's key_id picks which one must verify. An unknown key_id is refused.
pubs = [bytes.fromhex(h) for h in pub_hex.replace(",", " ").split()]
parts = open(sig).read().split()
match = [p for p in pubs if len(parts) == 3 and parts[1] == hashlib.sha256(p).hexdigest()[:16]]
if len(parts) != 3 or parts[0] != "meshembed-relsig-v1" or not match:
    print("INVALID: not a meshembed-relsig-v1 line for a pinned key", file=sys.stderr); sys.exit(1)
pub_raw = match[0]
try:
    Ed25519PublicKey.from_public_bytes(pub_raw).verify(bytes.fromhex(parts[2]), open(sums, "rb").read())
    print("ok")
except (InvalidSignature, ValueError):
    print("INVALID", file=sys.stderr); sys.exit(1)
'@ | Set-Content -Path $verifyPy -Encoding ASCII
        # 0.3.88 (WS-4/WS-5): the verify runs as a WAITED process whose ExitCode is read (never a bare `&` and a raw $LASTEXITCODE), every
        # argument quoted by hand (Start-Process joins -ArgumentList with spaces; $ReleasePubKeyHex is TWO space-separated keys during a rotation and
        # %TEMP% may contain a space), stderr captured to a file and logged on failure, and the helper removed only after the process has exited.
        if (-not (Test-Path -LiteralPath $verifyPy)) { throw "verifier_helper_missing: $verifyPy was not written - aborting install" }
        Info "verifier helper written: $verifyPy"
        $verifyErr = Join-Path $env:TEMP "meshembed_verify_sums.err"
        $verifyOut = Join-Path $env:TEMP "meshembed_verify_sums.out"
        $verifyArgs = '"{0}" "{1}" "{2}" "{3}"' -f $verifyPy, $SumsPath, $SigPath, $ReleasePubKeyHex
        $vp = Start-Process -FilePath $VerifyPython -ArgumentList $verifyArgs -Wait -PassThru -NoNewWindow -RedirectStandardError $verifyErr -RedirectStandardOutput $verifyOut
        $vp.WaitForExit()                                  # belt and braces: -Wait with -PassThru can leave ExitCode unset on PS 5.1 until the handle is cached
        $null = $vp.Handle
        $sigRc = $vp.ExitCode
        $verifyErrText = ""
        if (Test-Path -LiteralPath $verifyErr) { $verifyErrText = (Get-Content -LiteralPath $verifyErr -Raw -ErrorAction SilentlyContinue) }
        Remove-Item $verifyPy, $verifyErr, $verifyOut -ErrorAction SilentlyContinue
        if ($null -eq $sigRc) { throw "verifier_exit_unknown: the verifier returned no exit code - aborting install" }
        if ($sigRc -isnot [int] -or $sigRc -ne 0) {
            if ($verifyErrText) { Info "verifier stderr: $($verifyErrText.Trim())" }
            throw "release signature verification FAILED (verifier exit code $sigRc) - aborting install"
        }
        Info "verifier exit code: $sigRc"
        Info "release signature valid"

        # Bind the pip TARBALL to the now-authenticated SHA256SUMS. Verifying the
        # SUMS signature only proves the LIST is genuine; the artifact we install
        # must match a hash IN it -- otherwise a signature-verified installer
        # still pip-installs an unchecked archive (the gap this closes). Download
        # it, compare its SHA256 to the entry for its archive name, install from
        # the verified LOCAL copy. Not listed -> warn + fall back to URL
        # (graceful); listed but MISMATCHED -> tampering -> abort.
        $TarballName = "$($ReleaseTag).tar.gz"
        $WantSha = $null
        foreach ($ln in [IO.File]::ReadAllLines($SumsPath)) {
            $cols = $ln.Trim() -split '\s+', 2
            if ($cols.Count -eq 2 -and $cols[1].Trim() -eq $TarballName) { $WantSha = $cols[0].Trim().ToLower(); break }
        }
        if ($WantSha) {
            $TarPath = Join-Path $env:TEMP $TarballName
            # Prefer the frozen release-asset tarball over GitHub's on-demand
            # archive (regenerable bytes would turn this hash check into an
            # outage); fall back for tags without the asset. Parity with
            # install.sh / install-mac.sh.
            $TarballAssetUrl = "https://github.com/Clusterhive-io/meshembed-node-agent/releases/download/$($ReleaseTag)/$($TarballName)"
            try {
                Invoke-WebRequest -Uri $TarballAssetUrl -OutFile $TarPath -UseBasicParsing -ErrorAction Stop
            } catch {
                try {
                    Invoke-WebRequest -Uri $PackageSource -OutFile $TarPath -UseBasicParsing -ErrorAction Stop
                } catch {
                    throw "could not download the release tarball to verify it - aborting install"
                }
            }
            $GotSha = (Get-FileHash -Algorithm SHA256 -Path $TarPath).Hash.ToLower()
            if ($GotSha -ne $WantSha) { throw "release TARBALL sha256 mismatch - refusing to install tampered code (expected $WantSha, got $GotSha)" }
            Info "release tarball verified against SHA256SUMS"
            $PipSource = $TarPath
        } elseif ($SumsRequired) {
            throw "SHA256SUMS for $ReleaseTag does not list $TarballName - refusing to install unverified code"
        } else {
            Info "SHA256SUMS does not list $TarballName; tarball hash NOT verified (pre-v0.3.66 tag)"
        }
    } catch {
        if ($_.Exception.Message -like "*refusing to install*" -or `
            $_.Exception.Message -like "*aborting install*" -or `
            $_.Exception.Message -like "*tampered code*") { throw }
        if ($SumsRequired) {
            throw "SHA256SUMS for $ReleaseTag could not be fetched or checked ($($_.Exception.Message)) - refusing to install unverified code"
        }
        Info "release signature verification SKIPPED: no SHA256SUMS for $ReleaseTag (pre-v0.3.66 tag)"
    }
}
Info "First-time install downloads PyTorch (~700 MB) - takes 2-5 min."

# Always maintainable (docs/DESIGN_NODE_MAINTENANCE_2026-10-14.md): pip must work in the
# node's interpreter -- it is this installer's tool and maintenance's fallback.
& $NodePython -m pip --version *> $null
if ($LASTEXITCODE -ne 0) {
    & $NodePython -m ensurepip --upgrade *> $null
    if ($LASTEXITCODE -eq 0) { Ok "pip seeded into $NodePython" } else { Warn "could not seed pip into $NodePython (no ensurepip)" }
}

# NB: NO `2>&1 | ForEach-Object` - see comment in TryInstallPythonViaWinget.
# pip writes `[notice] A new release of pip is available` to stderr which
# would crash strict-mode PS when piped. Let pip print natively; the
# transcript still captures everything for diagnostics.
& $NodePython -m pip install --upgrade --progress-bar on --no-warn-script-location $PipSource
# Captured IMMEDIATELY. $LASTEXITCODE is global and every later external
# command overwrites it, so the optional block below would otherwise decide
# whether this install is considered to have succeeded: its failure would abort
# the whole install over an explicitly optional component, and worse, its
# SUCCESS would mask a real failure here and report "installed" over a broken
# node.
$pipRc = $LASTEXITCODE

# Optional batch-inference runtime, OFF unless the operator sets
# MESHEMBED_ENABLE_LLM=1. A Python wheel is executable code, unlike model
# weights, which are data pinned by SHA-256 -- so it is the operator's
# decision, taken here in the signed installer, rather than something the
# daemon does to their machine at runtime. Without it the node advertises no
# LLM models and the scheduler never routes generation to it.
# Prebuilt py3-none wheels live on the project's own index, not on PyPI.
# Pinned: the fleet's LLM canaries carry answers generated on this exact
# runtime version (docs/LLM_DETERMINISM.md). A node on a different point
# release could produce a different token and be scored for it.
# CPU-feature guard (docs/DESIGN_CPU_FEATURE_GUARD_2026-10-14.md): the x86 runtime needs
# AVX2 (PF_AVX2_INSTRUCTIONS_AVAILABLE = 40; every AVX2 CPU also has FMA/F16C). Without it
# the import dies with an illegal instruction and takes embeddings down too, so such a
# machine never gets the runtime, loses one a previous install left, and remembers it.
$llmSkipped = ""
$llmIdx = ""
if (@('AMD64', 'x86') -contains $env:PROCESSOR_ARCHITECTURE) {
    try {
        Add-Type -Namespace MeshEmbed -Name Cpu -ErrorAction Stop -MemberDefinition `
            '[DllImport("kernel32.dll")] public static extern bool IsProcessorFeaturePresent(uint feature);'
        if (-not [MeshEmbed.Cpu]::IsProcessorFeaturePresent(40)) { $llmSkipped = "cpu_unsupported:avx2,fma,f16c" }
    } catch { }
}
if ($llmSkipped) {
    if ($env:MESHEMBED_ENABLE_LLM -eq "1") { Warn "This CPU lacks AVX2 -- it cannot run the inference runtime. Embeddings only." }
    $env:MESHEMBED_ENABLE_LLM = "0"
    & $NodePython -c "import importlib.util,sys; sys.exit(0 if importlib.util.find_spec('llama_cpp') else 1)" *> $null
    if ($LASTEXITCODE -eq 0) {
        & $NodePython -m pip uninstall -y llama-cpp-python *> $null
        if ($LASTEXITCODE -eq 0) { Ok "removed the inference runtime: this CPU cannot run it" } else { Warn "could not remove llama-cpp-python" }
    }
    if ((Test-Path $envFile) -and ((Get-Content $envFile -Raw) -match '(?m)^MESHEMBED_ENABLE_LLM=')) {
        $t = (Get-Content $envFile -Raw) -replace '(?m)^MESHEMBED_ENABLE_LLM=.*$', 'MESHEMBED_ENABLE_LLM=0'
        [System.IO.File]::WriteAllText($envFile, $t, (New-Object System.Text.UTF8Encoding($false)))
    }
}
# IH-4 (RT-HASH; docs/DESIGN_IH4_RUNTIME_HASH_PINNING_2026-11-07.md): the runtime is executable code, so every byte is
# pinned here, in the signed installer: one row per (variant, platform), its upstream URL installed only when the
# sha256 matches; jinja2 + diskcache pinned the same way from PyPI only. No extra index, no fall-through, --no-deps.
# The same table is in install.sh and install-mac.sh (a test compares them). No row for this machine = no runtime.
$LlmPinUrl = "https://github.com/abetlen/llama-cpp-python/releases/download"
$LlmPins = @{
    "cpu/AMD64"   = @("$LlmPinUrl/v0.3.35/llama_cpp_python-0.3.35-py3-none-win_amd64.whl", "31590ea000d5aff6f05f1e428048e72318a83709288159a5bd4dabec530080bb")
    "cu124/AMD64" = @("$LlmPinUrl/v0.3.35-cu124/llama_cpp_python-0.3.35-py3-none-win_amd64.whl", "84f7218c1e9cf21014b9770c65064c5a3674dd2f4fbc312c5d6bb40cec0fb269")
}
$LlmDepPins = @(
    "jinja2==3.1.6 --hash=sha256:85ece4451f492d0c13c5dd7c13a64681a86afae63a5f347908daf103ce6d2f67",
    "diskcache==5.6.3 --hash=sha256:5e31b2d5fbad117cc363ebaf6b689474db18a1f6438bc82358b024abd4c2ca19"
)
function Install-PinnedLlmRuntime([string]$variant) {   # 0 = installed, 1 = the install failed, 2 = no pin here
    $pin = $LlmPins["$variant/$env:PROCESSOR_ARCHITECTURE"]
    if (-not $pin) { return 2 }
    $dir = Join-Path ([System.IO.Path]::GetTempPath()) ("meshembed-llm-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $dir | Out-Null
    try {
        $req = Join-Path $dir "runtime.txt"
        $lines = @("llama-cpp-python @ $($pin[0]) --hash=sha256:$($pin[1])") + $LlmDepPins
        [System.IO.File]::WriteAllLines($req, $lines, (New-Object System.Text.UTF8Encoding($false)))
        # IH4-2: a reinstall / OTA reuses the node's python, which may hold an OLD unhashed install: force the replacement
        & $NodePython -m pip install --require-hashes --no-deps --force-reinstall --only-binary :all: `
            --index-url https://pypi.org/simple -r $req | Out-Host
        if ($LASTEXITCODE -ne 0) { return 1 }
        return 0
    } finally {
        Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue
    }
}
# IH4-UPG (auditor 2026-11-08T17:07:54Z, MEDIUM): a runtime already in the node's python (an earlier opt-in) is
# replaced by the pinned one on EVERY install / upgrade, flag or not; if that cannot be verified it is removed
# (llm_skipped=runtime_unverified). The node's opt-in setting is not changed by this.
# WIN-STASH (auditor 2026-11-08T18:50:34Z, LOW): replacing the runtime while the daemon runs (every install / upgrade /
# OTA here does) cannot delete the OLD runtime's loaded DLLs, so pip renames its llama_cpp folder to a "~" stash next
# to it in site-packages and leaves it (160, 2026-11-08: "~lama_cpp", 4 files). Not importable, but unverified code our
# installer left on disk. The stash is swept: at the start of every install (the last run's, unlocked since that
# restart), after the synchronous restart, and by the OTA restart helper. Only pip's stash names of llama_cpp (and its
# dist-info) match -- pip's AdjacentTempDirectory: "~", then its leading characters, then a tail of the name.
$RuntimeStashPattern = '^~[-~.=%0-9]*(llama_cpp|lama_cpp|ama_cpp|ma_cpp|a_cpp|_cpp)(_python-[0-9][0-9.]*\.dist-info)?$'
function Get-NodeSitePackages {
    try {
        $out = & $NodePython -c "import sysconfig; print(sysconfig.get_paths()['purelib'])" 2>$null | Select-Object -First 1
        if ($out) { $site = "$out".Trim(); if (Test-Path -LiteralPath $site -PathType Container) { return $site } }
    } catch { }
    return ""
}
function Remove-RuntimeStash([string]$when) {
    $site = Get-NodeSitePackages
    if (-not $site) { return }
    $stashes = @(Get-ChildItem -LiteralPath $site -Directory -Force -ErrorAction SilentlyContinue |
                 Where-Object { $_.Name -match $RuntimeStashPattern })
    foreach ($d in $stashes) {
        try {
            Remove-Item -LiteralPath $d.FullName -Recurse -Force -ErrorAction Stop
            Info "removed pip's stash of an old inference runtime ($when): $($d.Name)"
        } catch {
            Warn "pip's stash of an old inference runtime is still in use ($when): $($d.Name) -- the next install removes it"
        }
    }
}
Remove-RuntimeStash "before install"
$llmOn = ($env:MESHEMBED_ENABLE_LLM -eq "1"); $llmReplaceOnly = $false
if (-not $llmOn) {
    & $NodePython -c "import importlib.util,sys; sys.exit(0 if importlib.util.find_spec('llama_cpp') else 1)" *> $null
    if ($LASTEXITCODE -eq 0) {
        Write-Host "  An inference runtime from an earlier install is present: replacing it with the hash-pinned one (or removing it)."
        $llmOn = $true; $llmReplaceOnly = $true
    }
}
if ($llmOn) {
    Write-Host "  Installing the batch-inference runtime (operator opted in, or replacing an earlier one)."
    # CUDA build when an NVIDIA driver new enough for CUDA 12.4 (>= 551) is
    # present; CPU otherwise. Only cu124 has a Windows wheel. Falls back to CPU.
    $llmIdx = "cpu"
    if (($env:MESHEMBED_LLM_BACKEND -ne "cpu") -and (Get-Command nvidia-smi -ErrorAction SilentlyContinue)) {
        try {
            $drv = (& nvidia-smi --query-gpu=driver_version --format=csv,noheader 2>$null | Select-Object -First 1).Trim().Split(".")[0]
            if ([int]$drv -ge 551) { $llmIdx = "cu124" } else { Write-Host "  NVIDIA driver $drv is below what the CUDA wheel needs (551) -- CPU runtime." }
        } catch { $llmIdx = "cpu" }
    }
    Write-Host "  Installing the batch-inference runtime: $llmIdx build, pinned by sha256."
    $llmRc = Install-PinnedLlmRuntime $llmIdx
    if (($llmRc -eq 1) -and ($llmIdx -ne "cpu")) {
        Write-Warning "$llmIdx runtime install failed -- falling back to the CPU build."
        $llmRc = Install-PinnedLlmRuntime "cpu"
    }
    if ($llmRc -eq 1) { Write-Warning "llama-cpp-python install failed -- this node will serve embeddings only." }
    if ($llmRc -eq 2) { Write-Warning "no pinned inference runtime for this machine ($env:PROCESSOR_ARCHITECTURE) -- this node will serve embeddings only." }
    # IH4-2: on a reused python an OLD unhashed runtime may still be there: anything but a verified install removes it
    if ($llmRc -ne 0) { & $NodePython -m pip uninstall -y llama-cpp-python *> $null }
    # IH4-1: the closure is CHECKED, not assumed (the pinned set is installed --no-deps). A failed check removes it.
    if ($llmRc -eq 0) {
        & $NodePython -m pip check *> $null
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "the inference runtime's dependencies are incomplete -- removing it; this node will serve embeddings only."
            & $NodePython -m pip uninstall -y llama-cpp-python *> $null
            $llmRc = 3
        }
    }
    # The manifest says WHY there is no runtime when the install did not land.
    & $NodePython -c "import importlib.util,sys; sys.exit(0 if importlib.util.find_spec('llama_cpp') else 1)" *> $null
    if ($LASTEXITCODE -ne 0) {
        $llmSkipped = switch ($llmRc) { 2 { "runtime_unpinned_platform" } 3 { "runtime_deps_missing" } default { "runtime_install_failed" } }
        if ($llmReplaceOnly) { $llmSkipped = "runtime_unverified" }
        $llmIdx = ""
    }
}
if ($pipRc -ne 0) {
    FailWithDiagnostic "pip install exited $pipRc. See above for the error. Common causes: network blocked, no disk space, antivirus quarantining wheels."
}
$script:state.pipInstalled = $true
Ok "meshembed-node installed"

# pip exiting 0 does NOT mean the upgrade landed: the resolver treats an already
# satisfied requirement as success, and `python` on PATH is not guaranteed to be
# the interpreter the scheduled task runs. Without this, a no-op upgrade still
# restarts the daemon, which then reports the OLD version to the backend - the
# exact silent failure that kept the fleet on v0.3.40 (Linux has had this guard
# since v0.3.45). The expected version comes from the source URL actually used,
# so a custom MESHEMBED_PACKAGE_URL (local wheel, branch tarball) skips the check
# rather than failing it against a stale literal. $PackageSource stays the
# canonical URL even when the tarball binding installs from a verified local
# copy ($PipSource), so a signature-verified release still gets this guard.
# [0-9A-Za-z.]: a PEP 440 pre-release tag (v0.3.78rc1) is checked too, never skipped (RC-2, 2026-10-23)
if ($PackageSource -match '/tags/v([0-9][0-9A-Za-z.]*)\.tar\.gz$') {
    $wantVersion = $Matches[1]
    $gotVersion = & $NodePython -c "import importlib.metadata as m; print(m.version('meshembed-node'))" 2>$null | Select-Object -First 1
    if ($null -ne $gotVersion) { $gotVersion = "$gotVersion".Trim() }
    if ($gotVersion -ne $wantVersion) {
        FailWithDiagnostic "post-install check: python reports meshembed-node '$gotVersion', expected '$wantVersion'. The upgrade did not land in this interpreter - not restarting the daemon."
    }
    Ok "post-install check: meshembed-node $gotVersion"
}

# D-4 / PB-V (v0.3.80): the INSTALLED package must be able to START. v0.3.79 printed "INSTALLATION VERIFIED" here on a
# node that could not start (an import on the start path). The self-check imports every module + the start guards with
# the task's own interpreter, isolated (-I): no network, no key, no file, no thread. A failure stops the install HERE:
# nothing is registered and the task is not (re)started on it.
# SC-1 (auditor 07:53Z): NO "2>&1" here and a LOCAL Continue: under this script's EAP "Stop", Windows PowerShell 5.1
# turns a redirected native stderr line into a terminating error, which would fail a node that CAN start.
# developer2 2026-12-31 (auditor MAIN 19:42:51Z, point 4): on Windows the runtime Microsoft's C++ libraries are brought
# first; if torch still cannot load, the runtime is tried ONCE more and the self-check runs again.
$rtState = ''
if ($env:OS -eq 'Windows_NT') {
    Step "Windows runtime for torch"
    $rtState = Install-VcRuntime
    Info "Windows runtime: $rtState"
    if ($rtState -eq 'needs_restart') { FailWithDiagnostic "Restart the computer and run this command again." }
}
$scOut = & {
    $ErrorActionPreference = 'Continue'
    & $NodePython -I -m meshembed_node selfcheck | Select-Object -Last 1
}
if ($LASTEXITCODE -ne 0 -and "$scOut" -match 'torch_not_loadable') {
    Info "torch cannot load yet: trying the runtime once more, then the self-check again"
    $rtState = Install-VcRuntime -SkipLook
    if ($rtState -eq 'needs_restart') { FailWithDiagnostic "Restart the computer and run this command again." }
    $scOut = & {
        $ErrorActionPreference = 'Continue'
        & $NodePython -I -m meshembed_node selfcheck | Select-Object -Last 1
    }
}
if ($LASTEXITCODE -ne 0) {
    if ("$scOut" -match 'torch_not_loadable') {
        FailWithDiagnostic "post-install selfcheck: torch cannot load on this computer (runtime: $rtState). $(Get-VcRuntimeSentence) The node is not started."
    }
    FailWithDiagnostic "post-install selfcheck: $scOut - the installed node cannot start; not restarting it."
}
Ok "$scOut"

# --- Step 5: Register with backend (skip if existing healthy install) -
Step "Register node with backend"

if ($skipRegister) {
    Info "Reusing existing registration (NODE_ID=$NodeId)"
    Ok "Skipped - already registered"
} else {
    $stdoutTmp = New-TemporaryFile
    $stderrTmp = New-TemporaryFile
    # INS-1: the token goes to the child in its environment, not on its command line (readable by every local user).
    $registerArgs = @("-m", "meshembed_node", "register",
                      "--backend", $BackendUrl,
                      "--json", "--no-save")
    if ($Force) { $registerArgs += "--force" }
    # -Fresh discards this hardware's existing node and enrols a NEW one
    # (reputation from zero). The DEFAULT is to re-establish: keep the node's
    # identity and earned history and rotate only the credentials, because the
    # operator asked to fix this box, not to throw away its track record.
    if ($Fresh) {
        $registerArgs += "--fresh"
        Warn "-Fresh: enrolling a NEW node. Any reputation earned on this hardware is discarded."
    }

    $env:MESHEMBED_REGISTER_INVITE = $InviteToken
    try {
        $proc = Start-Process -FilePath python `
            -ArgumentList $registerArgs `
            -NoNewWindow -Wait -PassThru `
            -RedirectStandardOutput $stdoutTmp `
            -RedirectStandardError  $stderrTmp
    } finally {
        Remove-Item Env:MESHEMBED_REGISTER_INVITE -ErrorAction SilentlyContinue
    }

    $registerJson = Get-Content $stdoutTmp -Raw -ErrorAction SilentlyContinue
    $registerErr  = Get-Content $stderrTmp -Raw -ErrorAction SilentlyContinue
    Remove-Item $stdoutTmp, $stderrTmp -ErrorAction SilentlyContinue

    if ($proc.ExitCode -ne 0) {
        # Hardware-already-registered: offer an auto-recover hint instead of a flat error.
        if ($registerErr -match 'hardware_already_registered_as_(N-\d+)') {
            # Since 2026-08-08 the backend RE-ESTABLISHES your own node instead of
            # refusing, so reaching this means the hardware belongs to a DIFFERENT
            # operator, or -Fresh/-Force was passed. Deleting the node is no
            # longer the remedy -- it would discard reputation that re-running
            # plainly would have preserved.
            $existingN = $matches[1]
            Warn "Backend reports this hardware is already registered as $existingN."
            Warn "If $existingN is yours, re-run WITHOUT -Fresh/-Force: it will be re-established, keeping its reputation."
            Warn "If it belongs to another operator, that is a Sybil refusal and is working as intended."
            FailWithDiagnostic "hardware_already_registered_as_$existingN (see above for recovery)"
        }
        if ($registerErr -match 'invite_token_already_used') {
            FailWithDiagnostic "Invite token has been consumed by a previous attempt. Generate a fresh one from the operator dashboard."
        }
        if ($registerErr -match 'invite_token_expired') {
            FailWithDiagnostic "Invite token has expired (24h after generation). Generate a fresh one."
        }
        Write-Host "  stderr:" -ForegroundColor Yellow
        Write-Host $registerErr -ForegroundColor Yellow
        FailWithDiagnostic "Registration failed (python exit $($proc.ExitCode)). See stderr above."
    }
    $ans = Read-RegisterAnswer -StdoutText "$registerJson"
    if (-not $ans.ok) {
        if ($ans.words) { Warn "Words printed before the answer: $($ans.words)" }
        FailWithDiagnostic "The registration answer could not be read ($(if ($registerJson) { $registerJson.Length } else { 0 }) characters). This computer may have been registered: remove the new row under Machines, make a new invitation, and run the command again."
    }
    $NodeId = $ans.data.PSObject.Properties['node_id'].Value
    if ($ans.already) {
        # already enrolled: a success; the credentials already on disk stand (the same path as a healthy existing install)
        Ok "This machine is already enrolled - keeping the credentials already on disk."
        $skipRegister = $true
    } else {
        $ApiKey  = $ans.data.PSObject.Properties['api_key'].Value
        $NodeNum = $ans.data.PSObject.Properties['node_number'].Value
        $script:state.registered = $true
        $script:state.node_id = $NodeId
        $script:state.api_key = $ApiKey
        Ok ("Node registered - N-{0:D4} ({1})" -f $NodeNum, $NodeId.Substring(0, [Math]::Min(12, $NodeId.Length)))
    }
}

# --- Step 6: Generate keypair + write .env (atomic) -------------------
Step "Write credentials to disk"

$script:state.config_dir = $configDir

# ACL repair (carried over from v1) - see comment in v1 for the pathlib(0o700) trap.
if (Test-Path $configDir) {
    $canWrite = $false
    try {
        $probe = Join-Path $configDir ".write-probe-$([guid]::NewGuid())"
        Set-Content -Path $probe -Value "x" -ErrorAction Stop
        Remove-Item $probe -Force -ErrorAction SilentlyContinue
        $canWrite = $true
    } catch { }
    if (-not $canWrite) {
        Info "Repairing locked-down ACL on $configDir"
        & takeown.exe /F $configDir /R /D Y 2>&1 | Out-Null
        & takeown.exe /F $configDir /R /D S 2>&1 | Out-Null
        & icacls.exe $configDir /grant "$($env:USERNAME):(OI)(CI)F" /T /Q | Out-Null
    }
}
New-Item -ItemType Directory -Force -Path $configDir | Out-Null

# Keypair (skip if reusing existing install)
if ($skipRegister -and ($envText0 -match 'MESHEMBED_NODE_PRIVKEY=([^\r\n]+)')) {
    $PrivKey = $matches[1]
    Info "Reusing existing keypair"
} else {
    $PrivKey = (& $NodePython -c "from meshembed_node.crypto import generate_keypair; print(generate_keypair()[0])").Trim()
    if (-not $PrivKey) { FailWithDiagnostic "Failed to generate ed25519 keypair" }
}

$envContent = @"
MESHEMBED_BACKEND=$BackendUrl
MESHEMBED_NODE_API_KEY=$ApiKey
MESHEMBED_NODE_ID=$NodeId
MESHEMBED_NODE_PRIVKEY=$PrivKey
"@
$utf8NoBom = New-Object System.Text.UTF8Encoding $false
[System.IO.File]::WriteAllText($envFile, $envContent, $utf8NoBom)

# Best-effort ACL lockdown -- Set-Acl with SetAccessRuleProtection needs
# SeSecurityPrivilege, which standard (non-admin) accounts don't have.
# Failing the install over file permissions would be silly; the file
# already lives under $env:USERPROFILE\.meshembed which only the user
# can read by default. Try the hardened ACL, fall back to "inherit from
# the user profile dir" with a warning.
try {
    $acl = Get-Acl $envFile
    $acl.SetAccessRuleProtection($true, $false)
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        $env:USERNAME, "FullControl", "Allow"
    )
    $acl.AddAccessRule($rule)
    Set-Acl $envFile $acl
    $aclNote = "ACL: $env:USERNAME only"
} catch [System.Security.AccessControl.PrivilegeNotHeldException] {
    Warn "Could not lock ACL ($($_.Exception.Message.Split([Environment]::NewLine)[0])); inheriting from $env:USERPROFILE\.meshembed (still per-user readable). Re-run elevated to harden if you care."
    $aclNote = "ACL: inherited from .meshembed dir (best-effort)"
} catch {
    Warn "Could not lock ACL ($($_.Exception.Message.Split([Environment]::NewLine)[0])); inheriting from .meshembed dir."
    $aclNote = "ACL: inherited from .meshembed dir (best-effort)"
}

$script:state.env_written = $true
Ok ".env written to $envFile (UTF-8 no BOM, $aclNote)"

# --- Step 7: Create Task Scheduler entry ------------------------------
$taskName = "MeshEmbed Node"

# S4U (v0.3.76): "run whether or not the user is logged on" WITHOUT a stored password, plus a
# start-at-boot trigger, so a node survives logoff and reboots without anyone logging in (operator
# set 160 this way 2026-10-16; auditor 15:17Z: S4U is the more secure choice -- no credential is
# stored, and the node authenticates to the backend with its own api key, not Windows creds).
# Registering an S4U task needs elevation. Without it the task stays the interactive logon task it
# always was; upgrades never need admin (OTA runs as the node), so only an ELEVATED run converts.
function Test-Elevated {
    try {
        return ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}
function New-NodeTaskPrincipal([bool]$S4U) {
    if ($S4U) {   # least privilege: the user's own token, Limited, no password; the name from the TOKEN (FX-4 C-2)
        return New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType S4U -RunLevel Limited
    }
    return New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive
}
# FX-4 (auditor 2026-10-27 07:19Z/09:54Z): the task runs as the installing user's OWN account, RunLevel Limited --
# never SYSTEM, never Highest, never a group. Checked on a fresh install and on every upgrade; never kept silently.
# A positive match on the installing user (WS-3: no principal is ever named): a SYSTEM, service, group or other-user
# task can never equal it, on any Windows language. A run that is itself a service account never vouches for a task.
# C-2 (auditor 10:12Z): judged by the process TOKEN (its SID, its domain\user), never by environment variables; a
# UserId that carries a domain must match on both parts.
function Test-NodeTaskPrincipal($pr) {
    if (-not $pr -or $pr.GroupId -or ''+$pr.RunLevel -ne 'Limited') { return $false }
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $me = $id.User.Value
    if ($me -in 'S-1-5-18', 'S-1-5-19', 'S-1-5-20') { return $false }
    $uid = ''+$pr.UserId
    if ($uid -eq $me) { return $true }
    $mine = @($id.Name -split '\\', 2); $theirs = @($uid -split '\\', 2)
    if ($theirs.Count -eq 2) {
        return $mine.Count -eq 2 -and [string]::Equals($theirs[0], $mine[0], 'OrdinalIgnoreCase') -and
               [string]::Equals($theirs[1], $mine[1], 'OrdinalIgnoreCase')
    }
    return [string]::Equals($uid, $mine[-1], 'OrdinalIgnoreCase')
}
function Test-RunAsSystem { return [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -eq 'S-1-5-18' }
# C-1 (auditor 10:12Z): on a fresh install a task whose principal reads back wrong is REMOVED (or at least disabled)
# before the install fails, so no trigger can start it under the principal this check refused.
function Assert-RegisteredNodeTaskPrincipal([string]$Name) {
    $pr = (Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue).Principal
    if (Test-NodeTaskPrincipal $pr) { return }
    $fate = 'removed'
    try { Unregister-ScheduledTask -TaskName $Name -Confirm:$false -ErrorAction Stop }
    catch {
        $fate = 'disabled (could not be removed)'
        try { Disable-ScheduledTask -TaskName $Name -ErrorAction Stop | Out-Null }
        catch { $fate = 'NEITHER removed NOR disabled: remove it by hand in Task Scheduler' }
    }
    FailWithDiagnostic "The task registered with an unexpected principal (UserId=$($pr.UserId) RunLevel=$($pr.RunLevel)); it was $fate and NOT started. Expected your own account, RunLevel Limited."
}
# FX-4-W (0.3.86; auditor design GO 2026-11-17 17:31:48Z, C3; #204 R1/R2 2026-11-19 21:12:39Z / 21:49:57Z): FX-4 above reads the task's
# DECLARED principal; it cannot see that an S4U task of an Administrators account may run with Administrators ENABLED. The installer
# cannot read the daemon's future token. What it CAN read is the token of THIS installer run (the account that runs the installer, which
# is the account the task is registered for on a fresh install; on an upgrade the task's own account is compared by SID first, below).
# NOT Get-LocalGroupMember (it throws on orphaned / AzureAD SIDs). R1: WindowsIdentity.Groups lists only ENABLED groups, and an UN-elevated
# admin account's filtered token carries Administrators as DENY-ONLY: the deny-only claim, and `whoami /groups` when .Claims is unusable,
# count too. A read that fails says so ("could not check"), never silence. WARN only.
function Get-NodeAccountAdminState {
    # 0.3.87 W1 (PB-W 160, 2026-11-20, auditor FINDING 1): on PS 5.1 the .NET reads returned not_admin for a deny-only Administrators token
    # (.Claims was non-empty but held no denyonlysid match), so the warning was silent on the host it is for. `whoami /groups /fo csv`
    # is now the PRIMARY read: it lists the Administrators SID for an enabled OR a deny-only token, matched as the QUOTED csv field (the SID
    # column; never the localized words, 160 prints Spanish). The .NET reads are only the fallback when whoami cannot run, and a fallback
    # that finds nothing says could_not_check, never not_admin.
    try {
        $admins = New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'
        $who = $null
        try { $who = & whoami /groups /fo csv 2>$null } catch { $who = $null }
        if ($LASTEXITCODE -eq 0 -and $who) {
            if (($who -join "`n") -match [regex]::Escape('"' + $admins.Value + '"')) { return 'admin' }
            return 'not_admin'
        }
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        foreach ($g in $id.Groups) { if ($g.Value -eq $admins.Value) { return 'admin' } }
        $denySid = 'http://schemas.microsoft.com/ws/2008/06/identity/claims/denyonlysid'
        if ($id.Claims) {
            foreach ($c in $id.Claims) { if ($c.Type -eq $denySid -and $c.Value -eq $admins.Value) { return 'admin' } }
        }
        return 'could_not_check'
    } catch { return 'could_not_check' }
}
# R2: on an upgrade the task's own account is known ($t.Principal.UserId); a task UserId may be 'user', 'HOST\user' or a SID, so compare
# SIDs, never names. A difference (or a failed translation) is said loudly as could not check, never a silent pass.
function Test-NodeTaskAccountIsThisRun([string]$TaskUserId) {
    try {
        $me = [Security.Principal.WindowsIdentity]::GetCurrent().User
        if ($TaskUserId -match '^S-1-') { $sid = New-Object Security.Principal.SecurityIdentifier $TaskUserId }
        else { $sid = (New-Object Security.Principal.NTAccount $TaskUserId).Translate([Security.Principal.SecurityIdentifier]) }
        return ($sid.Value -eq $me.Value)
    } catch { return $false }
}
function Write-NodeAccountAdminWarning([string]$TaskUserId = '') {
    if ($TaskUserId -and -not (Test-NodeTaskAccountIsThisRun $TaskUserId)) {
        Warn "FX-4-W: could not check this task's own account (it is registered as '$TaskUserId'; this installer run is '$([Security.Principal.WindowsIdentity]::GetCurrent().Name)')."
        return
    }
    switch (Get-NodeAccountAdminState) {
        'admin' { Warn "FX-4-W: this account is a local Administrator. The node's task says RunLevel Limited, but on such accounts the daemon can still run with Administrators enabled (a known issue, fixed in a later release). The daemon logs 'admin_token: admins_enabled' at every start; see the release notes." }
        'could_not_check' { Warn "FX-4-W: could not check whether this account is a local Administrator (the daemon will check its own token at every start)." }
        default { }
    }
}
# FX-2 (P2-F3, auditor 2026-10-26 20:25Z): a task registered before "run" keeps "-m meshembed_node". Only that EXACT
# legacy form is rewritten ('rewrite'); the current form is 'keep'; anything else is 'warn', never overwritten silently.
function Resolve-NodeTaskArguments([string]$Current) {
    $cur = ((''+$Current) -replace '\s+',' ').Trim()
    if ($cur -ceq '-m meshembed_node') { return 'rewrite' }
    if ($cur -ceq '-m meshembed_node run') { return 'keep' }
    return 'warn'
}
$useS4U = Test-Elevated
$existingTask7 = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue

# On UPGRADE the task already exists -- re-registering it requires elevation
# (Register-ScheduledTask -Force -> "Acceso denegado" 0x80070005), and it's
# pointless: pip already replaced the code and the task has RestartCount 999.
# Skip it so upgrades NEVER need admin. The daemon exits non-zero after a
# successful self-update; the task's restart-on-failure then relaunches it on
# the new code (~1 min). Only a fresh install (or a missing task) registers.
if ($UpgradeOnly -and $existingTask7) {
    Step "Task Scheduler entry"
    # An upgrade used to update the CODE and leave the TASK DEFINITION alone,
    # which made the v0.3.48 watchdog nearly inert: its whole point was to
    # recover a clean exit, and every node needing that is by definition an
    # existing install. So refresh the settings that matter, in place.
    #
    # Set-ScheduledTask on your OWN task needs no elevation, unlike
    # Register-ScheduledTask -Force (which throws Access Denied 0x80070005).
    # Everything here is wrapped: a task that keeps running with old settings
    # is far better than an install that aborts at the last step.
    try {
        $t = Get-ScheduledTask -TaskName $taskName -ErrorAction Stop
        $needsUpdate = $false

        # RestartCount only fires on a NON-ZERO exit; the watchdog is what covers
        # every other exit. Since v0.3.73 it is a STANDALONE time trigger with its
        # repetition set at creation (the old one was grafted onto the logon
        # trigger via .Repetition, which some PowerShell builds cannot assign).
        # Add it next to whatever triggers the task already has.
        $hasWatchdog = $false
        foreach ($trg in $t.Triggers) {
            if ($trg.CimClass.CimClassName -eq 'MSFT_TaskTimeTrigger' -and
                $trg.Repetition -and $trg.Repetition.Interval) { $hasWatchdog = $true }
        }
        if (-not $hasWatchdog) {
            try {
                $watchdog = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
                            -RepetitionInterval (New-TimeSpan -Minutes 2) `
                            -RepetitionDuration (New-TimeSpan -Days 3650)
                $t.Triggers = @($t.Triggers) + $watchdog
                $needsUpdate = $true
            } catch {
                Warn "Watchdog trigger unavailable ($($_.Exception.Message)); keeping the existing triggers."
            }
        }
        # No console window: run pythonw.exe when it sits beside the python.exe the
        # task runs (closing that console killed N-135493, 0xC000013A, 2026-10-10).
        $act = $t.Actions[0]
        if ($act -and $act.Execute -and $act.Execute -match 'python\.exe$') {
            $pw = Join-Path (Split-Path -Parent $act.Execute) 'pythonw.exe'
            if (Test-Path $pw) {
                $act.Execute = $pw
                $needsUpdate = $true
            }
        }
        if ($act) {
            $fx2 = Resolve-NodeTaskArguments $act.Arguments
            if ($fx2 -eq 'rewrite') {
                $act.Arguments = '-m meshembed_node run'
                $needsUpdate = $true
                Info "Task Arguments: legacy '-m meshembed_node' -> '-m meshembed_node run'."
            } elseif ($fx2 -eq 'warn') {
                Warn "Task Arguments are not '-m meshembed_node run' (found another value); left untouched."
            }
        }
        # S4U conversion (needs elevation): an interactive task stops at logoff; an S4U one
        # with a boot trigger does not. Only when this run IS elevated; otherwise say how.
        if ($t.Principal.LogonType -ne 'S4U') {
            if ($useS4U) {
                try {
                    $boot = New-ScheduledTaskTrigger -AtStartup
                    $t.Settings.Hidden = $true
                    $t2 = New-ScheduledTask -Action $t.Actions -Trigger (@($t.Triggers) + $boot) `
                          -Settings $t.Settings -Principal (New-NodeTaskPrincipal $true)
                    Register-ScheduledTask -TaskName $taskName -InputObject $t2 -Force | Out-Null
                    Ok "Task '$taskName' now runs whether or not you are logged on (S4U, no stored password) and at boot."
                    $t = Get-ScheduledTask -TaskName $taskName -ErrorAction Stop
                } catch {
                    Warn "Could not switch the task to run without a logged-on user ($($_.Exception.Message)); it keeps running at logon."
                }
            } else {
                Info "The node runs while you are logged on. To keep it running after logoff and at boot, run this installer once from an elevated PowerShell."
            }
        }
        # FX-4 on upgrade: a SYSTEM / Highest / group / other-user principal is corrected to the installing user's own
        # account, Limited, when this run can (elevated, and run by a person, not by SYSTEM); otherwise said loudly.
        if (-not (Test-NodeTaskPrincipal $t.Principal)) {
            $found = "UserId=$($t.Principal.UserId) RunLevel=$($t.Principal.RunLevel) GroupId=$($t.Principal.GroupId)"
            if ($useS4U -and -not (Test-RunAsSystem)) {
                try {
                    $t3 = New-ScheduledTask -Action $t.Actions -Trigger $t.Triggers -Settings $t.Settings -Principal (New-NodeTaskPrincipal $true)
                    Register-ScheduledTask -TaskName $taskName -InputObject $t3 -Force | Out-Null
                    $t = Get-ScheduledTask -TaskName $taskName -ErrorAction Stop
                    if (Test-NodeTaskPrincipal $t.Principal) {   # C-3: claimed only after the read-back passes
                        Warn "Task principal was not your own Limited account ($found); re-registered as you, RunLevel Limited."
                    } else {
                        Warn "Task principal is not your own Limited account ($found); re-registering did NOT fix it (read back: UserId=$($t.Principal.UserId) RunLevel=$($t.Principal.RunLevel)). Check the task in Task Scheduler."
                    }
                } catch {
                    Warn "Task principal is not your own Limited account ($found) and could not be corrected ($($_.Exception.Message))."
                }
            } else {
                Warn "Task principal is not your own Limited account ($found); NOT corrected by this run. Re-run this installer once from an elevated PowerShell, as the node's user."
            }
        }
        Write-NodeAccountAdminWarning $t.Principal.UserId   # FX-4-W (0.3.86): the TASK's account (compared by SID), a warning only
        if ($t.Settings.MultipleInstances -ne 'IgnoreNew') {
            $t.Settings.MultipleInstances = 'IgnoreNew'   # else the repetition stacks daemons
            $needsUpdate = $true
        }
        if ($t.Settings.RestartCount -lt 999) {
            $t.Settings.RestartCount = 999
            $t.Settings.RestartInterval = 'PT1M'
            $needsUpdate = $true
        }

        if ($needsUpdate) {
            $t | Set-ScheduledTask -ErrorAction Stop | Out-Null
            Ok "Task '$taskName' refreshed: 2-min watchdog trigger, no console window, restart-on-failure."
        } else {
            Ok "Task '$taskName' definition already current."
        }
    } catch {
        Warn "Could not refresh task settings ($($_.Exception.Message)). The task still runs with its previous configuration; a clean exit may not self-heal."
    }
    $script:state.task_created = $true
} else {
Step "Create Task Scheduler entry"

$pythonPath = (& $NodePython -c "import sys; print(sys.executable)").Trim()

# pythonw.exe (beside python.exe in the venv) runs the daemon with NO console
# window. With python.exe the task opened a console in the user's session, and
# closing it killed the node with 0xC000013A (N-135493, 2026-10-10; offline 14 h).
# The daemon logs to ~/.meshembed/node.log either way.
$taskExe = $pythonPath
$pythonwPath = Join-Path (Split-Path -Parent $pythonPath) "pythonw.exe"
if (Test-Path $pythonwPath) { $taskExe = $pythonwPath }

$action = New-ScheduledTaskAction `
    -Execute $taskExe `
    -Argument "-m meshembed_node run" `
    -WorkingDirectory $configDir

$trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME

# Self-heal after a CLEAN exit. -RestartCount below only fires when the action
# exits NON-ZERO; an exit 0 -- which is what the daemon's drain handler does on
# SIGTERM -- leaves the task simply stopped until the next logon. That is how a
# node goes silent for weeks on a machine that is switched on the whole time.
# A repeating trigger re-runs the action every 5 minutes. MultipleInstances is
# IgnoreNew below, so this does nothing while the daemon is alive and restarts
# it within 5 minutes once it is not.
# Wrapped because .Repetition is not assignable on every PowerShell/Windows
# build, and failing to register the task at all would be far worse than the gap
# this closes.
# Since v0.3.73 the watchdog is its OWN trigger (a time trigger whose repetition is
# set at creation), next to the logon trigger. It used to be grafted onto the logon
# trigger by assigning .Repetition, which is not assignable on every PowerShell
# build -- and when that failed the node had no watchdog at all.
$triggers = @($trigger)
try {
    $watchdog = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
        -RepetitionInterval (New-TimeSpan -Minutes 2) `
        -RepetitionDuration (New-TimeSpan -Days 3650)
    $triggers += $watchdog
    Info "Watchdog: a separate trigger re-checks every 2 min, so any exit self-heals."
} catch {
    Info "Watchdog trigger unavailable ($($_.Exception.Message)); restart-on-failure + logon only."
}

$settings = New-ScheduledTaskSettingsSet `
    -ExecutionTimeLimit (New-TimeSpan -Hours 0) `
    -RestartCount 999 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -MultipleInstances IgnoreNew `
    -StartWhenAvailable `
    -Hidden

$principal = New-NodeTaskPrincipal $useS4U
if ($useS4U) {
    $triggers += New-ScheduledTaskTrigger -AtStartup
    Info "Elevated install: the task runs whether or not you are logged on (S4U, no stored password) and at boot."
} else {
    Info "The node runs while you are logged on. Run this installer from an elevated PowerShell to keep it running after logoff and at boot."
}

$task = New-ScheduledTask `
    -Action $action `
    -Trigger $triggers `
    -Settings $settings `
    -Principal $principal

Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
# -Force overwrites an existing task. On upgrades the task already exists and the
# Unregister above can fail silently (it needs elevation / the task may be
# running), so without -Force Register threw 0x800700b7 ALREADY_EXISTS.
Register-ScheduledTask -TaskName $taskName -InputObject $task -Force | Out-Null
# FX-4 on a fresh install: read the principal back; the node never starts under anything but the user, Limited.
Assert-RegisteredNodeTaskPrincipal $taskName
Write-NodeAccountAdminWarning                  # FX-4-W: a warning only; nothing is refused

$script:state.task_created = $true
Ok "Task '$taskName' registered"
}  # end fresh-install task registration

# --- Step 8: Start the daemon -----------------------------------------
# The pause tool (DESIGN_H1 blocker 0.1): admin-owned, in Program Files (Users read+execute only). Elevated installs.
$PauseToolSource = @'
# MeshEmbed node (Windows): the REAL pause (DESIGN_H1 blocker 0.1). Run ELEVATED.
#   meshembed-node-pause.ps1 -Action Pause -Code <a-z_> | -Action Resume | -Action Status
param([ValidateSet('Pause','Resume','Status')][string]$Action = 'Status', [string]$Code = '')
$ErrorActionPreference = 'Stop'
$task = 'MeshEmbed Node'
$dir = Join-Path $env:ProgramData 'MeshEmbed'
$marker = Join-Path $dir 'node-paused'
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
# P2-F2/P2-F3 + FX-1 (auditor 2026-10-26 20:25Z/20:37Z): the daemon is identified by the task's OWN action, read at
# run time (Execute = the same full path, CommandLine ENDS with the task's Arguments), never by a hard-coded command
# line: 160's task runs "-m meshembed_node" with no "run". Every "cannot tell" falls to the safe side.
function TaskAction {     # $null = identity UNKNOWN
    $t = Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
    if (-not $t -or -not $t.Actions -or -not $t.Actions[0].Execute) { return $null }
    $exe = [Environment]::ExpandEnvironmentVariables($t.Actions[0].Execute.Trim().Trim('"'))
    if (-not [IO.Path]::IsPathRooted($exe)) { return $null }
    $args0 = ((''+$t.Actions[0].Arguments) -replace '\s+',' ').Trim()
    if (-not $args0) { return $null }   # an empty tail would match no daemon at all: unknown, never "none"
    [pscustomobject]@{ Exe = [IO.Path]::GetFullPath($exe); Leaf = [IO.Path]::GetFileName($exe); Args = $args0; State = ''+$t.State }
}
function NodeProcs {      # $null = cannot tell; an EMPTY array = none; else the daemon(s) or possible daemon(s)
    $a = TaskAction; if (-not $a) { return $null }
    # the task's own Arguments, plus (R-1, auditor 10:12Z) both known module forms of the same exe: a daemon started in
    # the other form (by hand, or still running across the upgrade's rewrite) is counted too -- counting more is safe
    $forms = @($a.Args, '-m meshembed_node', '-m meshembed_node run') | Select-Object -Unique
    $tail = '(^|\s)(' + (($forms | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')$'
    # the comma keeps an empty array an array: a bare @() reaches the caller as $null ("cannot tell")
    return ,@(Get-CimInstance Win32_Process | Where-Object {
        $p = $_.ExecutablePath
        $sameExe = ($p -and [string]::Equals($p, $a.Exe, 'OrdinalIgnoreCase')) -or (-not $p -and [string]::Equals($_.Name, $a.Leaf, 'OrdinalIgnoreCase'))
        $sameExe -and ((-not $_.CommandLine) -or ((($_.CommandLine -replace '\s+',' ').Trim()) -match $tail)) })
}
function NodeStopped {    # true ONLY when identity is known, no daemon process is left and the task is not Running
    $p = NodeProcs; $a = TaskAction
    return ($null -ne $p) -and ($p.Count -eq 0) -and ($null -ne $a) -and ($a.State -ne 'Running')
}
if ($Action -ne 'Status' -and -not $admin) { Write-Output 'refused: run elevated'; exit 2 }
switch ($Action) {
  'Pause' {
    if ($Code -notmatch '^[a-z_]{1,40}$') { Write-Output 'usage: -Action Pause -Code <small letters and _ only, no digits>'; exit 2 }
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    # WS-1 (auditor 2026-10-25): well-known SIDs, never names -- a localized Windows (es-ES "Administradores",
    # "Usuarios") has no group called "Administrators", and an NTAccount name lookup throws there.
    $sidSystem = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
    $sidAdmins = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
    $sidUsers  = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')
    $aclFailed = $false
    try {
        $acl = New-Object System.Security.AccessControl.DirectorySecurity
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($sid in $sidSystem, $sidAdmins) {
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))) }
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sidUsers, 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
        $acl.SetOwner($sidAdmins)
        Set-Acl -Path $dir -AclObject $acl
    } catch { $aclFailed = $true }
    # P-a: the marker is written whatever happened to the ACL -- its PRESENCE pauses the node
    Set-Content -LiteralPath $marker -Value ("code=$Code`nat=" + (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')) -NoNewline
    try {   # the marker's owner set explicitly (the default owner of an elevated admin's file is a policy setting)
        $macl = Get-Acl -LiteralPath $marker; $macl.SetOwner($sidAdmins); Set-Acl -LiteralPath $marker -AclObject $macl
    } catch { $aclFailed = $true }
    Disable-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue | Out-Null
    Stop-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
    for ($i = 0; $i -lt 60 -and -not (NodeStopped); $i++) { Start-Sleep -Seconds 1 }
    if (-not (NodeStopped)) { Write-Output 'pause_incomplete (marker set, a node process remains or cannot be ruled out)'; exit 1 }
    # WS-4: never claim a protected pause the ACL step did not deliver (the node IS paused: the marker exists)
    if ($aclFailed) { Write-Output 'pause_incomplete (acl_failed: marker set, node paused, directory not protected)'; exit 1 }
    Write-Output 'paused'
  }
  'Resume' {
    Remove-Item -LiteralPath $marker -Force -ErrorAction SilentlyContinue
    Enable-ScheduledTask -TaskName $task | Out-Null
    Start-ScheduledTask -TaskName $task
    Write-Output 'running'
  }
  'Status' {
    $m = Get-Item -LiteralPath $marker -Force -ErrorAction SilentlyContinue
    if ($m) {
      # WS-2: compare the owner's SID, never its (localized) display name
      $ownerSid = (Get-Acl -LiteralPath $marker).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
      if (($ownerSid -eq 'S-1-5-32-544' -or $ownerSid -eq 'S-1-5-18') -and -not $m.LinkType) { Write-Output 'paused' }
      else { Write-Output 'paused (marker NOT admin-owned)' }
    } else {
      $p = NodeProcs; $a = TaskAction
      if ($null -eq $p -or $null -eq $a) { Write-Output 'unknown' }
      elseif ($p.Count -gt 0 -or $a.State -eq 'Running') { Write-Output 'running' } else { Write-Output 'stopped' }
    }
  }
}
'@
if (Test-Elevated) {
    try {
        $toolDir = Join-Path $env:ProgramFiles 'MeshEmbed'
        New-Item -ItemType Directory -Force -Path $toolDir | Out-Null
        Set-Content -LiteralPath (Join-Path $toolDir 'meshembed-node-pause.ps1') -Value $PauseToolSource
        Ok "Pause tool: $toolDir\meshembed-node-pause.ps1 (elevated: -Action Pause -Code <reason> | Resume | Status)"
    } catch { Warn "Pause tool not installed: $($_.Exception.Message)" }
} else {
    Info "Pause tool needs an elevated install (it lives in Program Files, admin-only)."
}

# Upgrade restart: an OTA self-update (the daemon launched us, MESHEMBED_PACKAGE_URL
# set) exits non-zero on return and the task's restart-on-failure relaunches it --
# we're inside the daemon's task tree, so we must NOT stop it. A MANUAL run is NOT
# in the daemon's tree and nothing else restarts it, so we restart it here so the
# new code loads now. Start/Stop of your own task needs no admin (unlike Register).
if ($UpgradeOnly -and $existingTask7 -and (Test-NodePaused)) {
    Step "Start the daemon"
    Warn "The node is PAUSED ($PauseMarker): upgraded, NOT restarted (resume: meshembed-node-pause.ps1 -Action Resume, elevated)"
} elseif ($UpgradeOnly -and $existingTask7) {
    Step "Start the daemon"
    if ($env:MESHEMBED_PACKAGE_URL) {
        # OTA self-update: the daemon (our parent) exits after we return. Its
        # task's restart-on-failure only fires if it was registered with
        # RestartCount -- older tasks weren't, and we skip re-registration on
        # upgrade (admin). So spawn a DETACHED helper that restarts the task after a fixed
        # 8 s sleep (it does NOT wait for the daemon to exit; WIN-OTA-HELPER-SELF-KILL C1 corrects this
        # comment, and the stash of the old runtime is swept by the new daemon at its start). Deterministic, no admin, independent
        # of the task's restart settings. (Stop+Start is single-instance safe.)
        # WIN-STASH-RECUR (developer3, design 15235e062a0b; auditor GO 14:29:43Z; re-read 17:28:59Z): the helper stays IN
        # MEMORY. Its body goes to the child powershell in an environment variable and runs through -Command (no file on
        # disk, no -File, no -ExecutionPolicy: AppLocker/WDAC and EDR flag both). It writes its steps to ota-restart.log
        # (append-only; steps, counts and stash dir NAMES; exception TYPE only), retries the sweep 5 x 3 s, and logs the
        # final count. Every value is one single-quoted PowerShell string ('' escapes a quote).
        $otaSite = Get-NodeSitePackages
        $otaLog = Join-Path $configDir 'ota-restart.log'
        $helperBody = @'
$ErrorActionPreference = 'Continue'
$log = '__LOG__'
$site = '__SITE__'
$pattern = '__PATTERN__'
$task = '__TASK__'
function Log([string]$m) { try { Add-Content -LiteralPath $log -Encoding UTF8 -Value ("{0} {1}" -f (Get-Date -Format o), $m) } catch {} }
function StashLeft { @(Get-ChildItem -LiteralPath $site -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $pattern }) }
Log 'ota-restart: helper start'
Start-Sleep -Seconds 8
Stop-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
Start-ScheduledTask -TaskName $task
Log 'ota-restart: task restarted'
if (-not $site) { Log 'ota-restart: sweep skipped, site-packages not found'; exit 0 }
for ($try = 1; $try -le 5; $try++) {
    Start-Sleep -Seconds 3
    $left = StashLeft
    if ($left.Count -eq 0) { Log "ota-restart: sweep try $try, no stash left"; exit 0 }
    foreach ($d in $left) {
        try { Remove-Item -LiteralPath $d.FullName -Recurse -Force -ErrorAction Stop; Log "ota-restart: sweep try $try removed $($d.Name)" }
        catch { Log "ota-restart: sweep try $try, $($d.Name) still there ($($_.Exception.GetType().Name))" }
    }
}
Log "ota-restart: sweep end, $((StashLeft).Count) stash dir(s) left"
'@
        $helperBody = $helperBody.Replace('__LOG__', $otaLog.Replace("'", "''")).Replace('__SITE__', ([string]$otaSite).Replace("'", "''")).Replace('__PATTERN__', $RuntimeStashPattern.Replace("'", "''")).Replace('__TASK__', $taskName.Replace("'", "''"))
        $env:MESHEMBED_OTA_HELPER = $helperBody
        Start-Process powershell -WindowStyle Hidden -ArgumentList '-NoProfile','-Command','& ([scriptblock]::Create($env:MESHEMBED_OTA_HELPER))' | Out-Null
        Remove-Item Env:\MESHEMBED_OTA_HELPER -ErrorAction SilentlyContinue
        Ok "Auto-update: daemon will restart on the new code in ~10s (restart log: $otaLog)."
    } else {
        Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
        Start-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        Ok "Daemon restarted on the new code (reports new version on next poll, ~30s)."
        Remove-RuntimeStash "after the restart"
    }
    $script:state.daemon_started = $true
} elseif (Test-NodePaused) {
    Step "Start the daemon"
    Warn "The node is PAUSED ($PauseMarker): installed, NOT started (resume: meshembed-node-pause.ps1 -Action Resume, elevated)"
    try { Disable-ScheduledTask -TaskName $taskName -ErrorAction Stop | Out-Null } catch {}   # a re-registered task stays off
} else {
Step "Start the daemon"

Start-ScheduledTask -TaskName $taskName
Start-Sleep -Seconds 3
$taskAfter = Get-ScheduledTask -TaskName $taskName
$taskInfo = Get-ScheduledTaskInfo -TaskName $taskName
if ($taskAfter.State -notin @('Running','Ready')) {
    FailWithDiagnostic "Task did not start. State=$($taskAfter.State), LastRunTime=$($taskInfo.LastRunTime), LastTaskResult=$($taskInfo.LastTaskResult). Check Task Scheduler -> MeshEmbed Node -> History."
}
$script:state.daemon_started = $true
Ok "Task state: $($taskAfter.State)"
}  # end fresh-install daemon start

# --- Step 9: Handshake (the CRC) --------------------------------------
Step "Verify daemon credentials with backend handshake"

if ($NoVerify) {
    Warn "-NoVerify set - skipping handshake"
    $script:state.verified = $true
} elseif ($UpgradeOnly) {
    # On upgrade the credentials are already proven (the daemon has been
    # registering + polling). Skip the synthetic /register_node -- it would
    # OVERWRITE the node's real agent_version + gpu_model with the
    # "install-verify" placeholders (this is the "0.2.0-install-verify" version
    # the dashboard showed after an upgrade).
    Ok "Skipped on upgrade -- the existing daemon's credentials already work."
    $script:state.verified = $true
} else {
    Info "Posting a synthetic /register_node with the new API key (proves the daemon's credentials work)."
    $verifyPayload = @{
        node_id = $NodeId
        status = "idle"
        gpu_model = "install-verify"
        vram_free_mb = 0
        ram_free_mb = 1024
        max_chunks = 1
        tier = "B"
        agent_version = "0.2.0-install-verify"
    } | ConvertTo-Json
    $verifyOk = $false
    $verifyError = $null
    for ($i = 1; $i -le 5; $i++) {
        try {
            $resp = Invoke-WebRequest `
                -Method POST `
                -Uri "$BackendUrl/register_node" `
                -MaximumRedirection 0 `
                -Headers @{ "X-API-Key" = $ApiKey; "Content-Type" = "application/json" } `
                -Body $verifyPayload `
                -UseBasicParsing `
                -TimeoutSec 10 `
                -ErrorAction SilentlyContinue
            if ($null -eq $resp) { throw "no answer from register_node" }
            # a redirect is the sentence at once, with the key on this call: no five tries (auditor MAIN 15:54:40Z a; PowerShell 5.1 gives the 302 back)
            if ($resp.StatusCode -ge 300 -and $resp.StatusCode -lt 400) {
                FailWithDiagnostic "Something between this computer and MeshEmbed answers in its place, a login page or a filter, for example. The handshake was answered with a redirect (HTTP $($resp.StatusCode)); nothing was sent on."
            }
            if ($resp.StatusCode -eq 200) { $verifyOk = $true; break }
            $verifyError = "HTTP $($resp.StatusCode): $($resp.Content)"
        } catch {
            # the key is on this call: a redirect is the sentence at once, no five tries (auditor MAIN 15:54:40Z a)
            $hcode = 0
            try { $hcode = [int]$_.Exception.Response.StatusCode } catch { }
            if ($hcode -ge 300 -and $hcode -lt 400) {
                FailWithDiagnostic "Something between this computer and MeshEmbed answers in its place, a login page or a filter, for example. The handshake was answered with a redirect (HTTP $hcode); nothing was sent on."
            }
            $verifyError = $_.Exception.Message
        }
        Start-Sleep -Seconds 2
    }
    if (-not $verifyOk) {
        FailWithDiagnostic "Backend handshake failed after 5 attempts: $verifyError. The daemon won't be able to do this either. Common causes: firewall blocking outbound to $BackendUrl, API key not accepted, backend down."
    }
    $script:state.verified = $true
    Ok "Backend accepted the handshake (200 OK)"
}

# --- Install manifest (docs/DESIGN_NODE_MAINTENANCE_2026-10-14.md) ---------
# Where this node's Python and pip are and what was installed; read by
# `meshembed-node maintenance` and summarised on the poll. No secrets.
$miArgs = @('-I', '-m', 'meshembed_node.install_manifest', '--dir', $configDir,
            '--kind', $(if ($UpgradeOnly) { 'upgrade' } else { 'fresh' }), '--tag', $ReleaseTag, '--base', 'existing')
if ($llmIdx)     { $miArgs += @('--llm-build', $llmIdx) }
if ($llmSkipped) { $miArgs += @('--llm-skipped', $llmSkipped) }
& $NodePython @miArgs *> $null
if ($LASTEXITCODE -eq 0) { Ok "install manifest: $configDir\install.json" } else { Warn "could not write the install manifest" }

# --- Final banner -----------------------------------------------------
Write-Host ""
Write-Host "================================================================" -ForegroundColor Green
Write-Host "  [OK] INSTALLATION VERIFIED" -ForegroundColor Green
Write-Host "================================================================" -ForegroundColor Green
# $NodeNum is only set on a fresh registration; on UPGRADE_ONLY re-runs
# we reused the existing node and the number isn't available here. Show
# "(reused)" instead of crashing the final banner.
if ($script:state.Contains('node_number') -and $script:state.node_number) {
    Write-Host ("  Node:        N-{0:D4}" -f $script:state.node_number) -ForegroundColor White
} elseif (Get-Variable -Name NodeNum -Scope Script -ErrorAction SilentlyContinue) {
    Write-Host ("  Node:        N-{0:D4}" -f $NodeNum) -ForegroundColor White
} else {
    Write-Host  "  Node:        (existing registration reused)" -ForegroundColor White
}
Write-Host  "  Node ID:     $NodeId" -ForegroundColor White
Write-Host  "  Backend:     $BackendUrl" -ForegroundColor White
Write-Host  "  Config:      $envFile" -ForegroundColor White
Write-Host  "  Transcript:  $configDir\install.log" -ForegroundColor White
Write-Host  "  Dashboard:   $BackendUrl/operator" -ForegroundColor White
Write-Host ""
Write-Host  "  Task management:" -ForegroundColor Gray
Write-Host  "    Stop:      Stop-ScheduledTask -TaskName '$taskName'" -ForegroundColor Gray
Write-Host  "    Start:     Start-ScheduledTask -TaskName '$taskName'" -ForegroundColor Gray
Write-Host  "    Uninstall: Unregister-ScheduledTask -TaskName '$taskName' -Confirm:`$false" -ForegroundColor Gray
Write-Host  "    Logs:      Get-WinEvent -ProviderName 'Microsoft-Windows-TaskScheduler/Operational' | Where-Object { `$_.Message -like '*MeshEmbed*' } | Select -First 20" -ForegroundColor Gray
Write-Host "================================================================" -ForegroundColor Green
Write-Host ""
# P2-F1 (proof 2 on 160, 2026-10-25): a paused node is installed but NOT started; never claim it polls.
if (Test-NodePaused) {
    Write-Host "Node is PAUSED ($PauseMarker): installed, NOT started. Resume (elevated): meshembed-node-pause.ps1 -Action Resume" -ForegroundColor Yellow
} else {
    Write-Host "Node is online and polling for work. Check your operator dashboard." -ForegroundColor Green
}

Restore-InstallerQuickEdit
if ($transcriptStarted) { try { Stop-Transcript | Out-Null } catch {} }
if (-not (Hide-LogSecrets -Values @($InviteToken, $ApiKey))) {
    Write-Host "  The log could not be cleaned. Do not send it." -ForegroundColor Red
}
