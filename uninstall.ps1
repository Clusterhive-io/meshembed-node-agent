# uninstall.ps1 -- takes the MeshEmbed node and its Windows chat off THIS account (developer2, 2026-12-30; mended after auditor-3
# 03:45:42Z and auditor MAIN 03:45:29Z and 03:45:36Z).
#
# Prints by default and changes nothing. -Yes removes. -EndChat is the only way a running chat is ended. An elevated window is allowed;
# step 0 asks by SID whether the program is installed in THIS account. The agent's, the server's and the profile's state come from ONE
# place: the command's --look (exit 0 nothing running, 1 running, 2 not known). The work is in Invoke-Uninstall, which RETURNS a number;
# the script exits once, at the end. Restore-Task runs on the ordinary way out and in the finally for a throw only.
# Order: 0 installed here? (none of ours at all: exit 0 with the sentence). 1 the looks, before anything changes. 2 the task off, read back.
# 3 the idle agent ended by its task (60 s at most); a running chat stops without -EndChat. 4 remove-serve --yes (exit 0 required; an agent
# without the command and no serve folder = nothing of the chat here). 5 the task unregistered; the package by pip (exit 0 required,
# read back: import must fail); install.json LAST. Never deleted: the venv, the pause tool under Program Files (named as left).
# NOT RUN ON WINDOWS YET. Unsigned until the operator signs it.
param(
    [switch]$Yes,
    [switch]$EndChat
)
$ErrorActionPreference = 'Stop'
$TaskName = 'MeshEmbed Node'
$ConfigDir = Join-Path $env:USERPROFILE '.meshembed'
# the Local folder as Windows names it, the same answer the command gives (auditor-3 04:01:45Z, 2): never the environment
$ServeRoot = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'MeshEmbed'
$PauseTool = Join-Path ${env:ProgramFiles} 'MeshEmbed'
# the files the installer and the agent write in the config folder that are ours to remove, the keys included (auditor MAIN 03:42:53Z, 13)
$OurConfigFiles = @('.env', 'install.log', 'node.log', 'applied.json', 'last-result.json', 'pending.json',
                    'result.json', 'serve-probe.json', 'running.json', 'serve-coord.json', 'serve-plan-nonces.json', 'ready.json',
                    'agent-policy-version.json', 'start_guard.json', 'stage-cache-coordinator.json', 'run-ticket-nonces.json',
                    'pull_state.json', 'nonces.json', 'heals.json', 'agent-revocations.json', 'llm_probe.json',
                    'node_key', 'encryption_key', 'instance_id', 'serve-file-verified.json', 'ota-restart.log')
$script:taskRemoved = $false
$script:wasEnabled = $false
$script:taskName = $TaskName

function Say($m) { Write-Host $m }
function Is-Link($p) {
    # a link, or a path that cannot be looked at: both count as a link (nothing is touched)
    try { return [bool]((Get-Item -LiteralPath $p -Force -ErrorAction Stop).Attributes -band [IO.FileAttributes]::ReparsePoint) }
    catch { return $true }
}
function Test-OurTaskOwner($uidValue) {
    # the same rule as install.ps1's Test-NodeTaskPrincipal (lines 893 to 903), for the owner's part (no RunLevel here): the SID; else,
    # when the task's name has a domain, both parts must fit; else the bare name against the last part of ours. Never a name translated (WS-3).
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $me = $id.User.Value
    if ($me -in 'S-1-5-18', 'S-1-5-19', 'S-1-5-20') { return $false }
    $uid = ''+$uidValue
    if ($uid -eq $me) { return $true }
    $mine = @($id.Name -split '\\', 2); $theirs = @($uid -split '\\', 2)
    if ($theirs.Count -eq 2) {
        return $mine.Count -eq 2 -and [string]::Equals($theirs[0], $mine[0], 'OrdinalIgnoreCase') -and
               [string]::Equals($theirs[1], $mine[1], 'OrdinalIgnoreCase')
    }
    return [string]::Equals($uid, $mine[-1], 'OrdinalIgnoreCase')
}
function Get-OurServeFiles([string]$serveDir) {
    # the files of OURS in the serve folder, by the module's own names: rt (the set's three names and its manifest, in the set's folder
    # or its new- and old- forms), m (64 hex signs with .gguf, .part or .link-<n>), s (the socket), state (the ledger and the two state
    # files). Named folders only; a link is not entered. The listing stops the whole call when a folder cannot be read (auditor-3 07:32:17Z).
    $found = New-Object System.Collections.ArrayList
    if (-not (Test-Path -LiteralPath $serveDir)) { return }
    $set = '798580d8'
    $rt = Join-Path $serveDir 'rt'
    if (Test-Path -LiteralPath $rt) {
        foreach ($e in @(Get-ChildItem -LiteralPath $rt -Force -ErrorAction Stop)) {
            if (Is-Link $e.FullName) { continue }
            if (-not $e.PSIsContainer -and ($e.Name -eq "$set.sha256")) { [void]$found.Add($e) }
            if ($e.PSIsContainer -and ($e.Name -cmatch ("^" + $set + "(\.new-\d+|\.old-\d+-[0-9a-f]{8})?$"))) {
                foreach ($f in @(Get-ChildItem -LiteralPath $e.FullName -Force -ErrorAction Stop)) {
                    if (($f.Name -in @('llama-server.exe', 'ggml-rpc-server.exe', 'SYMLINKS.txt')) -and -not (Is-Link $f.FullName)) { [void]$found.Add($f) }
                }
            }
        }
    }
    $m = Join-Path $serveDir 'm'
    if (Test-Path -LiteralPath $m) {
        foreach ($f in @(Get-ChildItem -LiteralPath $m -File -Force -ErrorAction Stop)) {
            if ($f.Name -cmatch '^[0-9a-f]{64}\.gguf(\.part|\.link-\d+)?$' -and -not (Is-Link $f.FullName)) { [void]$found.Add($f) }
        }
    }
    $sock = Join-Path $serveDir 's\c.sock'
    if ((Test-Path -LiteralPath $sock) -and -not (Is-Link $sock)) { [void]$found.Add((Get-Item -LiteralPath $sock -Force)) }
    $state = Join-Path $serveDir 'state'
    foreach ($n in @('grants.json', 'serve-plan-nonces.json', 'last-start')) {
        $x = Join-Path $state $n
        if ((Test-Path -LiteralPath $x) -and -not (Is-Link $x)) { [void]$found.Add((Get-Item -LiteralPath $x -Force)) }
    }
    $found                                             # the elements, plainly: a caller takes @( ) of it (no comma; auditor-3 08:00:43Z)
}
function Test-OursInServe([string]$serveDir) {
    # 'the serve side is there' = the list of ours is not empty. A folder that cannot be read is NOT KNOWN, and not known counts as ours.
    try { return ((@(Get-OurServeFiles $serveDir)).Count -gt 0) } catch { return $true }
}
function Restore-Task {
    # no flag: the task is read first (auditor MAIN 05:33:01Z, 2). On: as it was. Off and on before: put it back, and read it back.
    if ($script:taskRemoved) { Say 'the task is already removed: nothing to put back'; return }
    $now = $null
    try { $now = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop } catch { if ($_.CategoryInfo.Category -ne 'ObjectNotFound') { Say 'the task cannot be read: check it by hand'; return } }
    if ($now -and $now.Settings.Enabled) { Say 'the task is as it was'; return }
    if (-not $script:wasEnabled) { Say 'the task is as it was (it was off before)'; return }
    if (-not $now) { Say 'the task is not there: nothing to put back'; return }
    try {
        Enable-ScheduledTask -TaskName $TaskName | Out-Null
        $back = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
        if ($back.Settings.Enabled) { Say 'task enabled again (read back)' } else { Say 'the task is not enabled after the attempt: enable it by hand' }
    }
    catch { Say 'the task could not be enabled again (for want of rights?): enable it by hand' }
}
function Invoke-Native([string]$exe, [string[]]$arguments) {
    # Windows PowerShell 5.1: a native program's stderr becomes an error record under Stop; here it is plain text (auditor-3 03:47:39Z, 3)
    $saved = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $global:LASTEXITCODE = $null
        $out = @(& $exe @arguments 2>&1 | ForEach-Object { "$_" })
        return @{ code = $global:LASTEXITCODE; text = ($out -join "`n"); lines = $out }
    }
    finally { $ErrorActionPreference = $saved }
}
function Get-Look($python) {
    # the command's look: agent / server / profile. Missing interpreter = not known. A command that does not exist here = nocommand.
    $r = @{ code = 2; agent = 'not_known'; server = 'not_known'; profile = 'not_known'; nocommand = $false }
    if (-not $python -or -not (Test-Path -LiteralPath $python)) { return $r }
    $n = Invoke-Native $python @('-m', 'meshembed_node', 'remove-serve', '--look')
    $r.code = $n.code
    # an agent without the command (invalid choice) or without --look (unrecognized arguments) is the same answer: too old (auditor MAIN 03:49:34Z, 3)
    if ($n.text -match 'invalid choice|unrecognized arguments') { $r.nocommand = $true; return $r }
    foreach ($line in $n.lines) {
        if ("$line" -match '^agent:\s*(\S+)') { $r.agent = $Matches[1] }
        if ("$line" -match '^server:\s*(\S+)') { $r.server = $Matches[1] }
        if ("$line" -match '^profile:\s*(\S+)') { $r.profile = $Matches[1] }
    }
    return $r
}
function Get-PackageState($python) {
    # 'there' / 'gone' / 'not_known'; a question that writes nothing: exit 3 = gone, 0 = there. A missing interpreter is 'gone'
    # (auditor-3 03:45:42Z: an interpreter that is gone counts as the package gone)
    if (-not $python -or -not (Test-Path -LiteralPath $python)) { return 'gone' }
    $n = Invoke-Native $python @('-c', "import importlib.util,sys; sys.exit(3 if importlib.util.find_spec('meshembed_node') is None else 0)")
    if ($n.code -eq 0) { return 'there' }
    if ($n.code -eq 3) { return 'gone' }
    return 'not_known'
}
function Get-OldAgents($me) {
    # an agent without the command: our python processes by OWNER SID, with meshembed_node in the line. Unreadable = 'not_known'.
    $found = @()
    foreach ($p in @(Get-CimInstance Win32_Process | Where-Object { $_.Name -match '^python[w]?\.exe$' })) {
        # the owner first: another account's process is not ours, whether its line can be read or not (auditor-3 03:45:42Z)
        $o = Invoke-CimMethod -InputObject $p -MethodName GetOwnerSid -ErrorAction SilentlyContinue
        if (-not $o -or -not $o.Sid) { return 'not_known' }
        if ($o.Sid -ne $me) { continue }
        if ($null -eq $p.CommandLine) { return 'not_known' }
        if ($p.CommandLine -match 'meshembed_node') { $found += $p }
    }
    $found                                             # the elements, plainly (auditor-3 08:00:43Z)
}

function Get-State($python, [string]$kind, $me) {
    # the ONE place that asks for the agent and the server, by the kind found in step 1 (auditor-3 03:50:38Z, 1)
    if ($kind -eq 'gone') { return @{ code = 0; agent = 'not_running'; server = 'not_running'; profile = 'absent'; nocommand = $true } }
    if ($kind -eq 'old') {
        # an empty answer is an empty array: @( ) keeps it a list, so Count is 0 with nobody running (auditor-3 08:03:11Z, 2)
        $old = @(Get-OldAgents $me)
        if ($old -contains 'not_known') { return @{ code = 2; agent = 'not_known'; server = 'not_running'; profile = 'absent'; nocommand = $true } }
        return @{ code = 0; agent = $(if ($old.Count -gt 0) { 'running' } else { 'not_running' }); server = 'not_running'; profile = 'absent'; nocommand = $true }
    }
    return Get-Look $python
}

function Invoke-Uninstall {
    # sets $script:rc and returns nothing (auditor MAIN 03:48:02Z; auditor-3 03:48:11Z: a return value would take every output line)
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $me = $id.User.Value
    Set-Location -LiteralPath $env:SystemRoot                    # nothing is run from the folder one stands in (python -m takes modules from it)
    $task = $null; $taskAsked = $true
    try { $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop } catch {
        if ($_.CategoryInfo.Category -eq 'ObjectNotFound') { $task = $null } else { Say 'the task cannot be asked: nothing changed'; $script:rc = 1; return }
    }
    $taskIsMine = $false; $taskOther = $false
    if ($task) {
        # the task's principal against this account: its name as the token gives it, or its SID; never a name looked up (WS-3)
        if (Test-OurTaskOwner $task.Principal.UserId) { $taskIsMine = $true } else { $taskOther = $true }
    }
    $configJson = Join-Path $ConfigDir 'install.json'
    $configIsMine = Test-Path -LiteralPath $configJson
    # 'serve side there' = something of OURS is in it (set files, a model, the socket, the ledger), not a stranger's file alone
    $serveDir = Join-Path $ServeRoot 'serve'
    $serveHere = Test-OursInServe (Join-Path $ServeRoot 'serve')
    if ($taskOther -and -not $taskIsMine) { Say 'A MeshEmbed task exists for another account. Run this in that account.'; $script:rc = 1; return }
    if (-not $taskIsMine -and -not $configIsMine -and -not $serveHere) {
        Say 'Nothing of MeshEmbed in this account. If it was installed in another account, run this there.'
        $script:rc = 0; return
    }
    $manifest = $null
    if ($configIsMine) { try { $manifest = Get-Content -LiteralPath $configJson -Raw | ConvertFrom-Json } catch { $manifest = $null } }
    $python = $null
    if ($manifest -and $manifest.python -and $manifest.python.path) { $python = [string]$manifest.python.path }
    if (-not $python -and $task -and $task.Actions) { $python = [string]$task.Actions[0].Execute }
    if ($python -match 'pythonw\.exe$') { $python = $python -replace 'pythonw\.exe$', 'python.exe' }
    $script:wasEnabled = [bool]($task -and $task.Settings.Enabled)
    $script:taskName = $TaskName
    Say "MeshEmbed in this account: task=$taskIsMine config=$configIsMine serve_folder=$serveHere task_enabled=$($script:wasEnabled)"
    if (-not $Yes) {
        # the plan (read only; auditor MAIN 07:30:11Z, auditor-3 07:32:17Z, MAIN 07:32:57Z): the same list as the removal uses
        $goes = New-Object System.Collections.ArrayList
        $stays = New-Object System.Collections.ArrayList
        $blocked = @($ConfigDir, $ServeRoot, (Join-Path $ServeRoot 'serve')) | Where-Object { (Test-Path -LiteralPath $_) -and (Is-Link $_) }
        if ($task) { [void]$goes.Add("the task 'MeshEmbed Node' (disabled, stopped, unregistered)") }
        if ((Get-PackageState $python) -eq 'there') { [void]$goes.Add('the program: pip uninstall meshembed-node (then read back)') }
        $ours = @()
        try { $ours = @(Get-OurServeFiles (Join-Path $ServeRoot 'serve')) } catch { $ours = @() }
        if ($ours.Count -gt 0) {
            $gguf = @($ours | Where-Object { $_.Name -like '*.gguf*' })
            $bytes = ($ours | Measure-Object -Property Length -Sum).Sum
            [void]$goes.Add(("the serve folder: {0} file(s) of ours ({1} model file(s), {2}; a model may be a second name of a file in the cache: nothing is freed then)" -f $ours.Count, $gguf.Count, $(if ($bytes -ge 1GB) { '{0:N2} GB' -f ($bytes / 1GB) } else { '{0:N0} MB' -f ($bytes / 1MB) })))
        }
        if ($configIsMine) {
            foreach ($f in @(Get-ChildItem -LiteralPath $ConfigDir -Force -ErrorAction SilentlyContinue)) {
                if (Is-Link $f.FullName) { [void]$stays.Add("$($f.Name) (a link: not touched)"); continue }
                if ($OurConfigFiles -contains $f.Name) { [void]$goes.Add("$($f.Name)") }
                elseif ($f.Name -ne 'install.json') { [void]$stays.Add("$($f.Name) (not on the list)") }
            }
            if ($manifest) { [void]$goes.Add('install.json (last, when everything above is out)') }
            $gg = Join-Path $ConfigDir 'gguf'
            if (Test-Path -LiteralPath $gg) {
                $gfiles = @(Get-ChildItem -LiteralPath $gg -File -Force -ErrorAction SilentlyContinue)
                $gb = ($gfiles | Measure-Object -Property Length -Sum).Sum
                [void]$stays.Add(("the downloaded models in gguf\ ({0} file(s), {1}; you may delete them yourself)" -f $gfiles.Count, $(if ($gb -ge 1GB) { '{0:N2} GB' -f ($gb / 1GB) } else { '{0:N0} MB' -f ($gb / 1MB) })))
            }
        }
        if ($manifest -and $manifest.venv) { [void]$stays.Add("the Python environment $($manifest.venv) (never deleted by this script)") }
        if (Test-Path -LiteralPath $PauseTool) { [void]$stays.Add('the pause tool under Program Files (removing it needs an administrator)') }
        if ($configIsMine -and (@($OurConfigFiles | Where-Object { $_ -in @('node_key', 'encryption_key', 'instance_id') -and (Test-Path -LiteralPath (Join-Path $ConfigDir $_)) }).Count -gt 0)) {
            Say 'After this the computer counts as new. To bring it back you need a new invitation.'
        }
        if ($blocked.Count -gt 0) { Say ("A LINK on the way ({0}): -Yes would refuse; nothing would be removed." -f (($blocked | ForEach-Object { Split-Path $_ -Leaf }) -join ', ')) }
        if ($goes.Count -gt 0) { Say 'WOULD REMOVE:'; foreach ($g in $goes) { Say "  $g" } }
        if ($stays.Count -gt 0) { Say 'STAYS:'; foreach ($x in $stays) { Say "  $x" } }
        Say 'Nothing was changed. To remove, run with -Yes. A running chat stops the removal unless -EndChat is given.'
        $script:rc = 0; return
    }

    foreach ($p in @($ConfigDir, $ServeRoot, (Join-Path $ServeRoot 'serve'))) {
        if ((Test-Path -LiteralPath $p) -and (Is-Link $p)) { Say "a link on the way ($(Split-Path $p -Leaf)): nothing removed"; $script:rc = 1; return }
    }

    # 1. the kind of agent, found once: 'gone' (the package is gone or the interpreter), 'old' (no --look), 'command' (the command answers)
    $pkg = Get-PackageState $python
    if ($pkg -eq 'gone') { $kind = 'gone' }
    else {
        $probe = Get-Look $python
        $kind = $(if ($probe.nocommand) { 'old' } else { 'command' })
    }
    if ($kind -ne 'command' -and $serveHere) { Say 'the serve side is there but the program is not (or is too old for it): finish it by hand'; $script:rc = 1; return }
    $look = Get-State $python $kind $me
    if ($look.agent -eq 'not_known' -or $look.server -eq 'not_known') {
        Say 'Run this again in a window opened as administrator.'; $script:rc = 1; return
    }
    if ($kind -eq 'gone') { Say 'the package is gone and there is no serve folder: nothing of the chat here' }
    if ($kind -eq 'old') { Say 'this agent has no remove-serve and no serve folder: nothing of the chat here' }
    # what was seen, said plainly (auditor-3 04:52:16Z, 1): the agent and the server, each by its state
    if ($kind -eq 'gone') { Say 'agent: not looked for: the program is no longer there' }
    else {
        if ($look.agent -eq 'running') { Say 'the agent is running' } else { Say 'no agent is running' }
        if ($look.server -eq 'running') { Say 'the chat (server) is running' } else { Say 'no chat (server) is running' }
    }
    if ($look.server -eq 'running' -and -not $EndChat) {
        Say 'A chat is running. Switch Inference off under Machines, wait a minute, start again.'; $script:rc = 1; return
    }

    # 2. the task off, read back (from here Restore-Task is the way back)
    if ($task) {
        Disable-ScheduledTask -TaskName $TaskName | Out-Null
        $after = $null
        try { $after = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop } catch { if ($_.CategoryInfo.Category -ne 'ObjectNotFound') { throw } }
        if ($after -and $after.Settings.Enabled) { Say 'the task is still enabled after the disable: nothing removed'; $script:rc = 1; return }
        Say 'task disabled (read back)'
    }

    # 3. the idle agent ends by its task; a running chat only with -EndChat; looked again, 60 s at most (the same kind as step 1)
    $look = Get-State $python $kind $me
    if ($kind -eq 'gone') { Say 'agent and chat: not looked for (the program is no longer there)' }
    elseif ($look.agent -ne 'not_running' -or $look.server -ne 'not_running') {
        # the second question, again, right before the Stop: a chat that began since the first look is refused without -EndChat (auditor-3 04:54:29Z, 1)
        if ($look.server -eq 'running' -and -not $EndChat) {
            Say 'A chat is running. Switch Inference off under Machines, wait a minute, start again.'
            $script:rc = 1; return                                   # the finally puts the task back: once (auditor-3 04:56:12Z)
        }
        Say 'ending it by its task'
        if ($task) { Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue }
        # 60 s by the CLOCK, not by turns: each look starts python, so counting turns took about 160 s (auditor-3 04:52:16Z, 4)
        $clock = [Diagnostics.Stopwatch]::StartNew()
        while ($clock.Elapsed.TotalSeconds -lt 60) {
            Start-Sleep -Seconds 1
            $look = Get-State $python $kind $me
            if ($look.agent -eq 'not_running' -and $look.server -eq 'not_running') { break }
        }
        $secs = [int]$clock.Elapsed.TotalSeconds
        if ($look.agent -ne 'not_running' -or $look.server -ne 'not_running') { Say "the agent or the chat did not end within 60 seconds (by the clock, $secs s): nothing more removed"; $script:rc = 1; return }
        Say "agent and chat ended after $secs s (by the clock)"
    }
    else { Say 'no agent or chat is running: nothing to end' }

    # 4. the serve side by the agent's own command; exit 0 required; an empty exit code counts as failed
    if ($look.nocommand) { Say 'serve side: nothing to remove here' }
    else {
        $n = Invoke-Native $python @('-m', 'meshembed_node', 'remove-serve', '--yes')
        foreach ($line in $n.lines) { Say "  $line" }   # Say = Write-Host
        if ($null -eq $n.code -or $n.code -ne 0) { Say "the serve side did not come out clean (exit $($n.code)): nothing more removed"; $script:rc = 1; return }
        Say 'serve side removed (exit 0)'
    }

    # 5. the task unregistered; the package by pip (exit 0 required), read back; install.json LAST
    if ($task) { Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false; $script:taskRemoved = $true; Say 'task removed' }
    if ($pkg -ne 'gone') {
        if (-not $python -or -not (Test-Path -LiteralPath $python)) { Say 'no interpreter: the program is not removed; install.json is kept'; $script:rc = 1; return }
        $n = Invoke-Native $python @('-m', 'pip', 'uninstall', '-y', 'meshembed-node')
        if ($null -eq $n.code -or $n.code -ne 0) { Say "pip did not remove the program (exit $($n.code)): install.json and the config folder are kept; start again"; $script:rc = 1; return }
        if ((Get-PackageState $python) -ne 'gone') { Say 'the package is still there after pip: install.json is kept; finish by hand'; $script:rc = 1; return }
        Say 'program removed (pip uninstall meshembed-node; read back)'
    }
    if ($manifest -and $manifest.venv) { Say 'kept: the venv folder that install.json names (never deleted by this script)' }
    if (Test-Path -LiteralPath $PauseTool) { Say 'kept: the pause tool under Program Files (removing it needs an administrator)' }

    $kept = @()
    $plainKept = 0
    if (Test-Path -LiteralPath $ConfigDir) {
        foreach ($f in @(Get-ChildItem -LiteralPath $ConfigDir -Force)) {
            if (Is-Link $f.FullName) { $kept += "$($f.Name) [a link or unreadable: nothing touched]"; continue }
            if ($OurConfigFiles -contains $f.Name) { Remove-Item -LiteralPath $f.FullName -Force; Say "removed: $($f.Name)" }
            elseif ($f.Name -ne 'install.json') { $kept += "$($f.Name) [not on the list]"; $plainKept += 1 }
        }
        foreach ($k in $kept) { Say "kept: $k" }
        # one sentence for plain files and folders only; a link is not called a model (auditor-3 05:36:47Z)
        if ($plainKept -gt 0) { Say 'These are not from MeshEmbed, or they are models you may delete yourself.' }
        if ($configIsMine -and (Test-Path -LiteralPath $configJson) -and -not (Is-Link $configJson)) { Remove-Item -LiteralPath $configJson -Force; Say 'removed: install.json (last: task, serve side and package are proven out)' }
        if (@(Get-ChildItem -LiteralPath $ConfigDir -Force -ErrorAction SilentlyContinue).Count -eq 0) { Remove-Item -LiteralPath $ConfigDir -Force; Say 'config folder removed (empty)' }
        else { Say 'config folder kept: it holds things that are not on the list' }
    }
    Say 'The machine row in the console stays until it is taken out under Machines.'
    Say 'done.'
    $script:rc = 0; return
}

$script:rc = 1
$finished = $false
try {
    Invoke-Uninstall | Out-Host
    $finished = ($script:rc -eq 0)
}
finally {
    if (-not $finished -and -not $script:taskRemoved) { Restore-Task }
}
if ($script:rc -isnot [int] -or $script:rc -lt 0 -or $script:rc -gt 255) { $script:rc = 1 }
exit $script:rc
