# Check install, upgrade and uninstall on a real Windows machine, with the
# installer pointed at a release served from this machine and the control
# server running under WSL.
# Usage: pwsh scripts/installer-check-windows.ps1 setup OLD_EXE NEW_EXE SERVER
#        pwsh scripts/installer-check-windows.ps1 a|b|c|d|e|f|g
# OLD_EXE and NEW_EXE are two builds of latchet.exe with different version
# numbers and SERVER is the Linux latchet-server. It installs and removes
# Latchet as administrator, so it runs only on a throwaway GitHub-hosted runner.
param([string]$Case, [string]$OldExe, [string]$NewExe, [string]$Server)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'This script changes the system it runs on; it runs only on GitHub-hosted runners.' }

$root = Split-Path -Parent $PSScriptRoot
$work = Join-Path $env:RUNNER_TEMP 'installer'
$release = Join-Path $work 'release'
$base = 'http://127.0.0.1:18090'
$installDir = Join-Path $env:ProgramFiles 'Latchet'
$exe = Join-Path $installDir 'latchet.exe'
$state = Join-Path $env:ProgramData 'Latchet\state'
$userDir = Join-Path $env:LOCALAPPDATA 'Latchet'
$userExe = Join-Path $userDir 'latchet.exe'
$userState = Join-Path $userDir 'state'

function Wait-Until([string]$What, [scriptblock]$Test, [int]$Seconds = 60) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while ($timer.Elapsed.TotalSeconds -lt $Seconds) {
        if (& $Test) { return }
        Start-Sleep -Milliseconds 500
    }
    throw "Timed out waiting for $What."
}

function Publish([string]$Directory, [string]$Program) {
    [void][IO.Directory]::CreateDirectory($Directory)
    $archive = Join-Path $Directory 'latchet-windows-amd64.zip'
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::Open($archive, 'Create')
    try { [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $Program, 'latchet.exe') | Out-Null } finally { $zip.Dispose() }
    $hash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
    [IO.File]::WriteAllText((Join-Path $Directory 'SHA256SUMS'), "$hash  latchet-windows-amd64.zip`n")
    ssh-keygen -q -Y sign -f (Join-Path $work 'key') -n latchet-release (Join-Path $Directory 'SHA256SUMS')
    if ($LASTEXITCODE -ne 0) { throw 'ssh-keygen could not sign SHA256SUMS' }
}

function Test-Download { try { Invoke-WebRequest -Uri "$base/new/SHA256SUMS" -UseBasicParsing | Out-Null; $true } catch { $false } }
# What a step starts ends with it, so each case runs its own two servers.
function Start-Web {
    Start-Process -FilePath python -ArgumentList '-m', 'http.server', '18090', '--bind', '127.0.0.1', '--directory', $release -WindowStyle Hidden `
        -RedirectStandardOutput (Join-Path $work 'web.log') -RedirectStandardError (Join-Path $work 'web.err') | Out-Null
    Wait-Until 'the release server' { Test-Download } 30
}
function Start-Server {
    Start-Process -FilePath wsl.exe -ArgumentList '--', '/usr/local/bin/latchet-server', '--data', '/root/latchet-server', 'run' -WindowStyle Hidden `
        -RedirectStandardOutput (Join-Path $work 'server.log') -RedirectStandardError (Join-Path $work 'server.err') | Out-Null
}
function Stop-Server { wsl.exe -- pkill latchet-server; Start-Sleep -Seconds 2 }

if ($Case -eq 'setup') {
    [void][IO.Directory]::CreateDirectory($work)
    ssh-keygen -q -t ed25519 -N '' -C smoke -f (Join-Path $work 'key')
    if ($LASTEXITCODE -ne 0) { throw 'ssh-keygen could not create the key' }
    Publish $release (Resolve-Path $OldExe).Path
    Publish (Join-Path $release 'new') (Resolve-Path $NewExe).Path
    foreach ($pair in @(@('old', $OldExe), @('new', $NewExe))) {
        [IO.File]::WriteAllText((Join-Path $work "$($pair[0])-version"), "$(& $pair[1] --version)".Split(' ')[1])
    }
    $pub = (Get-Content -LiteralPath (Join-Path $work 'key.pub') -Raw).Trim() -split ' '
    $template = [IO.File]::ReadAllText((Join-Path $root 'scripts\get.ps1'))
    [IO.File]::WriteAllText((Join-Path $work 'get.ps1'), $template.Replace('@LATCHET_ALLOWED_SIGNERS@', "smoke namespaces=`"latchet-release`" $($pub[0]) $($pub[1])"), (New-Object Text.UTF8Encoding($false)))
    $source = '/mnt/' + ((Resolve-Path $Server).Path -replace '^([A-Za-z]):', { $_.Groups[1].Value.ToLowerInvariant() } -replace '\\', '/')
    wsl.exe -- install -m 0755 $source /usr/local/bin/latchet-server
    if ($LASTEXITCODE -ne 0) { throw 'could not copy the server into WSL' }
    $network = wsl.exe -- /usr/local/bin/latchet-server --json --data /root/latchet-server init --listen 127.0.0.1:17300 --relay 127.0.0.1:17301 --advertise 127.0.0.1 | Out-String | ConvertFrom-Json
    [IO.File]::WriteAllText((Join-Path $work 'join-key'), $network.join_key)
    exit 0
}

$key = [IO.File]::ReadAllText((Join-Path $work 'join-key'))
$oldVersion = [IO.File]::ReadAllText((Join-Path $work 'old-version'))
$newVersion = [IO.File]::ReadAllText((Join-Path $work 'new-version'))
$env:LATCHET_DOWNLOAD_BASE = $base

# Runs the installer in Windows PowerShell, as a person's machine does. The
# node it starts inherits its handles, so the output goes to a file and only
# the installer itself is waited for. It gets the module path of a freshly
# opened window unless -FromPwsh keeps the one this PowerShell 7 hands down.
function Install([string[]]$Options = @(), [string]$Version, [string]$JoinKey, [switch]$FromPwsh) {
    $out = Join-Path $work 'out.log'
    $err = Join-Path $work 'out.err'
    $env:LATCHET_JOIN = $JoinKey
    $env:LATCHET_VERSION = $Version
    $modules = $env:PSModulePath
    if (-not $FromPwsh) { $env:PSModulePath = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine') }
    try {
        $arguments = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $work 'get.ps1')) + $Options
        $process = Start-Process -FilePath powershell.exe -ArgumentList $arguments -NoNewWindow -PassThru -RedirectStandardOutput $out -RedirectStandardError $err
        $null = $process.Handle
        if (-not $process.WaitForExit(300000)) { $process.Kill(); throw 'The installer did not finish in five minutes.' }
    } finally {
        $env:PSModulePath = $modules
        Remove-Item Env:LATCHET_JOIN, Env:LATCHET_VERSION -ErrorAction SilentlyContinue
    }
    $text = "$(Get-Content -LiteralPath $out -Raw)$(Get-Content -LiteralPath $err -Raw)"
    Write-Host ($text -replace '(?m)^', '    | ')
    Write-Host "installer exit: $($process.ExitCode)"
    [pscustomobject]@{ Code = $process.ExitCode; Text = $text }
}

function Get-Daemons { @(Get-CimInstance Win32_Process -Filter "Name = 'latchet.exe'" | Where-Object { $_.CommandLine -match '\sup(\s|$)' }) }
function Test-Registered([string]$Program, [string]$Directory) {
    $json = & $Program status --json --state-dir $Directory 2>$null
    ($LASTEXITCODE -eq 0) -and (($json | Out-String | ConvertFrom-Json).control.state -eq 'registered')
}
function Version-Of([string]$Program) { "$(& $Program --version)".Split(' ')[1] }
function Task-State { "$((Get-ScheduledTask -TaskName 'Latchet' -TaskPath '\' -ErrorAction SilentlyContinue).State)" }
function Uninstall([string]$Program, [string[]]$Options = @()) {
    & $Program uninstall --yes @Options | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "uninstall failed with exit code $LASTEXITCODE" }
    # The running program removes itself after it has exited.
    Wait-Until "$Program to be removed" { -not (Test-Path -LiteralPath $Program) } 30
}

# Nothing of an earlier case stays.
function Reset-Machine {
    $ErrorActionPreference = 'Continue'
    if (Test-Path -LiteralPath $exe) { & $exe uninstall --yes --purge 2>&1 | Out-Null }
    if (Test-Path -LiteralPath $userExe) { & $userExe uninstall --yes --purge --user 2>&1 | Out-Null }
    Stop-ScheduledTask -TaskName 'Latchet' -TaskPath '\' -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName 'Latchet' -TaskPath '\' -Confirm:$false -ErrorAction SilentlyContinue
    Get-Process -Name latchet -ErrorAction SilentlyContinue | Stop-Process -Force
    Start-Sleep -Seconds 2
    foreach ($path in $installDir, (Split-Path -Parent $state), $userDir) {
        Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Read-Path([string]$Scope) {
    $key = if ($Scope -eq 'Machine') { [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $true) } else { [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true) }
    [pscustomobject]@{ Key = $key; Value = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames'); Kind = "$($key.GetValueKind('Path'))" }
}
function Assert-Path([string]$Scope, [string]$Expected) {
    $now = Read-Path $Scope
    if ($now.Value -cne $Expected) { throw "The $Scope PATH is`n$($now.Value)`nnot`n$Expected" }
    if ($now.Kind -ne 'ExpandString') { throw "The $Scope PATH is now $($now.Kind)" }
    Write-Host "$Scope PATH as expected, $($now.Kind)"
}

Reset-Machine
try {
    Start-Web
    Start-Server
    switch ($Case) {
        'a' {
            $before = @{}
            foreach ($scope in 'Machine', 'User') {
                $path = Read-Path $scope
                $value = ($path.Value.TrimEnd(';') + ';%SystemRoot%\zz-test').TrimStart(';')
                $path.Key.SetValue('Path', $value, [Microsoft.Win32.RegistryValueKind]::ExpandString)
                $before[$scope] = $value
            }
            $run = Install -Options '-Name', 'win-a' -JoinKey $key
            if ($run.Code -ne 0) { throw 'the system install failed' }
            Assert-Path Machine "$($before.Machine);$installDir"
            Assert-Path User $before.User
            Uninstall $exe
            Assert-Path Machine $before.Machine
            Assert-Path User $before.User
            $run = Install -Options '-User', '-Name', 'win-a-user' -JoinKey $key
            if ($run.Code -ne 0) { throw 'the user install failed' }
            Assert-Path Machine $before.Machine
            Assert-Path User "$($before.User);$userDir"
            Uninstall $userExe '--user'
            Assert-Path Machine $before.Machine
            Assert-Path User $before.User
        }
        'b' {
            if ((Install -Options '-Name', 'win-b' -JoinKey $key).Code -ne 0) { throw 'the install failed' }
            Stop-Server
            try {
                # A first start that ends within ten seconds is not retried.
                Start-Sleep -Seconds 12
                # Each quick end doubles the launcher's wait, up to a minute.
                foreach ($round in 1..5) {
                    Wait-Until 'the node to be started again' { (Get-Daemons).Count -gt 0 } 90
                    Get-Daemons | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
                    Wait-Until 'the node to end' { (Get-Daemons).Count -eq 0 } 20
                }
                if ((Task-State) -ne 'Running' -or (Get-Daemons).Count) { throw 'the task is not waiting between restarts' }
                Write-Host 'the task waits between restarts; upgrading'
                $run = Install -Version new
                if ((Version-Of $exe) -ne $newVersion) { throw "the program is $(Version-Of $exe), not $newVersion" }
                Wait-Until 'the upgraded node to run' { (Task-State) -eq 'Running' -and (Get-Daemons).Count -eq 1 } 90
                if ($run.Text -match 'join key') { throw 'the message asks to check a join key, which this run did not use' }
                if ($run.Code -ne 0 -and $run.Text -notmatch 'keeps trying') { throw 'the message does not say that the node is installed and keeps trying' }
            } finally {
                Start-Server
            }
            Wait-Until 'the upgraded node to register' { Test-Registered $exe $state } 120
        }
        'c' {
            if ((Install -Options '-Name', 'win-c' -JoinKey $key).Code -ne 0) { throw 'the install failed' }
            $handle = [IO.File]::Open($exe, 'Open', 'Read', 'Read')
            try {
                $run = Install -Version new
            } finally {
                $handle.Dispose()
            }
            if ($run.Code -eq 0) { throw 'the upgrade succeeded although the program was held open' }
            if ($run.Text -notmatch 'Started the node again') { throw 'the message does not say the node was started again' }
            Wait-Until 'the node to run again' { (Task-State) -eq 'Running' -and (Test-Registered $exe $state) } 60
            if ((Version-Of $exe) -ne $oldVersion) { throw 'the program changed' }
        }
        'd' {
            # No service starts a per-user node again, and a node that cannot
            # reach the server at start gives up, so the upgrade has to say so.
            if ((Install -Options '-User', '-Name', 'win-d' -JoinKey $key).Code -ne 0) { throw 'the user install failed' }
            Stop-Server
            try {
                $run = Install -Options '-User' -Version new
                if ((Version-Of $userExe) -ne $newVersion) { throw 'the program was not upgraded' }
                if ($run.Text -match 'join key') { throw 'the message asks to check a join key, which this run did not use' }
                $running = (Get-Daemons).Count
                if (-not $running -and $run.Text -notmatch 'the node is not running\. Run the installer again') { throw 'the node is not running and the message does not say so' }
            } finally {
                Start-Server
            }
            # What the message says to do brings the node back.
            $run = Install -Options '-User'
            if ($run.Code -ne 0) { throw 'running the installer again failed' }
            Wait-Until 'the node to register' { Test-Registered $userExe $userState } 120
        }
        'e' {
            if ((Install -Options '-Name', 'win-e' -JoinKey $key).Code -ne 0) { throw 'the install failed' }
            Uninstall $exe
            $run = Install -Options '-Key', $key
            if ($run.Code -eq 0) { throw 'the installer joined over the settings of the earlier node' }
            $command = [regex]::Match($run.Text, '(?m)^    (Remove-Item .*?)\r?$').Groups[1].Value
            if (-not $command) { throw 'the installer printed no command for what is left' }
            Write-Host "running the printed command: $command"
            Invoke-Expression $command
            $run = Install -Options '-Key', $key
            if ($run.Code -ne 0) { throw 'the installer failed after the printed command' }
            if (-not (Test-Registered $exe $state)) { throw 'the node is not registered' }
        }
        'f' {
            if ((Install -Options '-Name', 'win-f' -JoinKey $key).Code -ne 0) { throw 'the install failed' }
            $left = {
                @(Get-ScheduledTask | Where-Object TaskName -like 'Latchet*' | ForEach-Object { "task $($_.TaskName)" })
                @(Get-NetAdapter -IncludeHidden | Where-Object { $_.Name -like 'latchet*' -or $_.InterfaceDescription -like '*latchet*' } | ForEach-Object { "adapter $($_.Name)" })
                @(Get-DnsClientNrptRule | Where-Object { "$($_.Comment) $($_.DisplayName) $($_.Namespace)" -match 'latchet' } | ForEach-Object { "NRPT rule $($_.Namespace)" })
                @(Get-NetFirewallRule | Where-Object { "$($_.DisplayName) $($_.Group)" -match 'latchet' } | ForEach-Object { "firewall rule $($_.DisplayName)" })
                @(Get-NetFirewallApplicationFilter | Where-Object Program -match 'latchet' | ForEach-Object { "firewall rule for $($_.Program)" })
                @(Get-NetRoute | Where-Object InterfaceAlias -like 'latchet*' | ForEach-Object { "route $($_.DestinationPrefix)" })
            }
            Wait-Until 'the adapter and the resolver rule' { $there = & $left; ($there -match '^adapter') -and ($there -match '^NRPT') -and ($there -match '^route') } 60
            Write-Host "before uninstall:`n$((& $left) -join "`n")"
            Uninstall $exe
            Start-Sleep -Seconds 10
            $there = @(& $left)
            if ($there.Count) { throw "left after uninstall:`n$($there -join "`n")" }
            if (Select-String -LiteralPath "$env:SystemRoot\System32\drivers\etc\hosts" -Pattern '^# latchet[^:]*:') { throw 'the hosts block is left' }
            if (Test-Path -LiteralPath $installDir) { throw "left in ${installDir}: $((Get-ChildItem -LiteralPath $installDir).Name -join ', ')" }
            Write-Host 'no task, adapter, resolver rule, firewall rule, route or program folder is left'
        }
        'g' {
            # "latchet update" typed in PowerShell 7 starts Windows PowerShell
            # with the module path of PowerShell 7.
            $run = Install -Options '-Name', 'win-g' -JoinKey $key -FromPwsh
            if ($run.Code -ne 0) { throw 'the install failed' }
            $run = Install -Version new -FromPwsh
            if ($run.Code -ne 0 -or (Version-Of $exe) -ne $newVersion) { throw 'the upgrade failed' }
        }
        default { throw "unknown case $Case" }
    }
    Write-Host "case $Case passed"
} catch {
    foreach ($log in (Join-Path $installDir 'daemon.log'), (Join-Path $userDir 'daemon.log'), (Join-Path $work 'server.log')) {
        if (Test-Path -LiteralPath $log) { Write-Host "== $log"; Get-Content -LiteralPath $log -Tail 30 | Out-Host }
    }
    Write-Host "::error::case ${Case}: $($_.Exception.Message)"
    exit 1
} finally {
    # A node left running would hold the step open.
    Stop-ScheduledTask -TaskName 'Latchet' -TaskPath '\' -ErrorAction SilentlyContinue
    Get-Process -Name latchet -ErrorAction SilentlyContinue | Stop-Process -Force
    wsl.exe -- pkill latchet-server
    Get-Process -Name python -ErrorAction SilentlyContinue | Stop-Process -Force
    $global:LASTEXITCODE = 0
}
