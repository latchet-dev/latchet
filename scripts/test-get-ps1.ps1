# Check get.ps1: it parses, the local proxy and TUN hints follow the saved
# settings, the Wintun download is checked, daemon errors are surfaced, and the
# output keeps its layout.
# Usage: pwsh -NoProfile -File scripts/test-get-ps1.ps1
# Needs PowerShell 7 on any platform; no Windows features are used. The
# blocks under test are cut out of get.ps1 itself, so the test follows the script.
$ErrorActionPreference = 'Stop'
$script = Join-Path $PSScriptRoot 'get.ps1'
$errors = $null
[void][System.Management.Automation.Language.Parser]::ParseFile($script, [ref]$null, [ref]$errors)
if ($errors) { $errors | ForEach-Object { Write-Error $_.Message }; exit 1 }

$text = (Get-Content -LiteralPath $script -Raw).Replace("`r`n", "`n")
$start = $text.IndexOf('# Whether the node serves the local proxy and runs TUN after this run')
$end = $text.IndexOf('# Saves what -Tun, -Router and -LocalProxy turn on')
if ($start -lt 0 -or $end -le $start) { throw 'get.ps1 no longer has the local proxy hint decision this test reads.' }
$block = $text.Substring($start, $end - $start)
$wrapper = [scriptblock]::Create(@"
param([switch]`$LocalProxy, [switch]`$Tun, [switch]`$NoTun, [switch]`$Ephemeral, [switch]`$User, `$state, [bool]`$registered = `$false)
`$exe = Join-Path (Split-Path `$state) latchet.exe
$block
"`$proxyHint `$tunOn `$setTun"
"@)

$root = Join-Path ([IO.Path]::GetTempPath()) ('get-ps1-test-' + [Guid]::NewGuid().ToString('N'))
$state = Join-Path $root 'state'
[void][IO.Directory]::CreateDirectory($state)
$failures = 0
function Case($label, $saved, $arguments, $expected) {
    Remove-Item -Path (Join-Path $state '*') -Force
    if ($saved) { Set-Content -LiteralPath (Join-Path $state 'node-config.json') -Value $saved }
    $arguments.state = $state
    $result = & $wrapper @arguments
    if ($result -eq $expected) { Write-Output "PASS $label" } else { Write-Output "FAIL $label : $result (expected $expected)"; $script:failures++ }
}
# The proxy hint follows the setting in force after this run, not the options alone.
Case 'removed proxy-only node keeps TUN off' '{"local_proxy":"127.0.0.1:7378"}' @{} 'True False False'
Set-Content -LiteralPath (Join-Path $root 'latchet.exe') -Value 'installed'
Case 'rejoin with basic access and no preferences' $null @{} 'False False False'
Remove-Item -LiteralPath (Join-Path $root 'latchet.exe')
Case 'fresh install defaults to TUN' $null @{} 'False True True'
Case 'with -NoTun skips default TUN' $null @{ NoTun = $true } 'False False False'
Case 'upgrade keeps non-TUN when not saved' $null @{ registered = $true } 'False False False'
Case 'with -LocalProxy skips default TUN' $null @{ LocalProxy = $true } 'True False False'
Case 'with -User never runs TUN' $null @{ User = $true } 'False False False'
Case 'this run turns the proxy on' $null @{ LocalProxy = $true } 'True False False'
Case 'an earlier latchet set turned it on' '{"router":false,"local_proxy":"127.0.0.1:7378"}' @{} 'True False False'
Case 'an ephemeral node reads no saved setting' '{"local_proxy":"127.0.0.1:7378","tun":true}' @{ Ephemeral = $true; User = $true } 'False False False'
Case 'this run turns TUN on' $null @{ Tun = $true } 'False True True'
Case 'an earlier latchet set turned TUN on' '{"tun":true}' @{ registered = $true } 'False True False'
Case 'a user install never runs TUN' '{"tun":true}' @{ User = $true } 'False False False'

# Unknown -Kind fails with a message that names computer and server; mixed-case valid values normalize to lowercase.
$kindValStart = $text.IndexOf("if (`$Kind) {")
$kindValEnd = $text.IndexOf('# Query the host CPU')
if ($kindValStart -lt 0 -or $kindValEnd -le $kindValStart) { throw 'get.ps1 no longer has the -Kind validation this test reads.' }
$kindValFn = [scriptblock]::Create("param([string]`$Kind)`n" + $text.Substring($kindValStart, $kindValEnd - $kindValStart) + "`n`$Kind")
$normServer = & $kindValFn 'Server'
$normComputer = & $kindValFn 'Computer'
if ($normServer -ceq 'server' -and $normComputer -ceq 'computer') {
    Write-Output 'PASS kind: mixed-case -Kind accepted and lowercased'
} else {
    Write-Output "FAIL kind: mixed-case normalization got '$normServer' / '$normComputer'"; $failures++
}
$badKindMsg = ''
try { & $kindValFn 'tablet' | Out-Null } catch { $badKindMsg = $_.Exception.Message }
if ($badKindMsg -like '*computer*' -and $badKindMsg -like '*server*') {
    Write-Output 'PASS kind: unknown -Kind rejected with hint'
} else {
    Write-Output "FAIL kind: unknown -Kind message: $badKindMsg"; $failures++
}
# The Wintun archive is accepted only with its pinned checksum.
$wintunStart = $text.IndexOf('$wintunUri = ')
$wintunEnd = $text.IndexOf('# The message and hint of the error the daemon printed last')
if ($wintunStart -lt 0 -or $wintunEnd -le $wintunStart) { throw 'get.ps1 no longer has the Wintun check this test reads.' }
. ([scriptblock]::Create($text.Substring($wintunStart, $wintunEnd - $wintunStart)))
$fakeZip = Join-Path $root 'wintun.zip'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$fakeSource = Join-Path $root 'wintun-source'
[void][IO.Directory]::CreateDirectory((Join-Path $fakeSource 'wintun/bin/amd64'))
Set-Content -LiteralPath (Join-Path $fakeSource 'wintun/bin/amd64/wintun.dll') -Value 'not the real library'
[IO.Compression.ZipFile]::CreateFromDirectory($fakeSource, $fakeZip)
$fakeDll = Join-Path $root 'wintun.dll'
$refused = $false
try { Expand-LatchetWintun -Zip $fakeZip -Architecture 'amd64' -Destination $fakeDll } catch { $refused = $_.Exception.Message -like '*SHA-256*' }
if ($refused -and -not (Test-Path -LiteralPath $fakeDll)) { Write-Output 'PASS a Wintun archive with another checksum is refused' } else { Write-Output 'FAIL a Wintun archive with another checksum was accepted'; $failures++ }
# Only the daemons of the given state directory are ended, not those of a
# directory that starts with the same text.
$stopStart = $text.IndexOf('function Stop-LatchetDaemonsOf')
$stopEnd = $text.IndexOf("'@", $stopStart)
if ($stopStart -lt 0 -or $stopEnd -le $stopStart) { throw 'get.ps1 no longer has Stop-LatchetDaemonsOf this test reads.' }
$script:fakeProcesses = @(
    [pscustomobject]@{ ProcessId = 1; CommandLine = '"C:\Program Files\Latchet\latchet.exe" --json up --state-dir "C:\Users\u\.latchet"' },
    [pscustomobject]@{ ProcessId = 2; CommandLine = '"C:\Program Files\Latchet\latchet.exe" --json up --state-dir "C:\Users\u\.latchet2"' },
    [pscustomobject]@{ ProcessId = 3; CommandLine = 'latchet.exe up --state-dir=C:\Users\u\.latchet --json' },
    [pscustomobject]@{ ProcessId = 4; CommandLine = 'latchet.exe up --state-dir C:\Users\u\.latchet\' }
)
$script:stopped = @()
function Get-CimInstance { param($ClassName, $Filter, $ErrorAction) $script:fakeProcesses }
function Stop-Process { param($Id, [switch]$Force, $ErrorAction) $script:stopped += $Id }
function Wait-Process { param($Id, $Timeout, $ErrorAction) }
. ([scriptblock]::Create($text.Substring($stopStart, $stopEnd - $stopStart)))
$count = Stop-LatchetDaemonsOf 'C:\Users\u\.latchet'
if ($count -eq 3 -and (($script:stopped | Sort-Object) -join ',') -eq '1,3,4') { Write-Output 'PASS a daemon of a directory with the same prefix is left running' } else { Write-Output ('FAIL stopped ' + ($script:stopped -join ',') + ' count ' + $count); $failures++ }
# The launcher written as daemon.ps1 runs alone: its Stop operation, after a
# `down` the old node cannot answer, ends only the daemons of its own state
# directory and reports it. Fakes stand in for latchet and the process tools.
$lsStart = $text.IndexOf('$stopFunctionSource = @''')
$lsEnd = $text.IndexOf('# The release build fills in the site')
if ($lsStart -lt 0 -or $lsEnd -le $lsStart) { throw 'get.ps1 no longer has the launcher this test reads.' }
$launcherSource = & ([scriptblock]::Create($text.Substring($lsStart, $lsEnd - $lsStart) + "`n`$launcherSource"))
$launcherDir = Join-Path $root 'launcher'
[void][IO.Directory]::CreateDirectory($launcherDir)
$launcherFile = Join-Path $launcherDir 'daemon.ps1'
$launcherState = Join-Path $launcherDir 'state'
[IO.File]::WriteAllText($launcherFile, $launcherSource.Replace('#STATE#', $launcherState))
$fakeDown = Join-Path $launcherDir 'fake-down.ps1'
$harness = Join-Path $launcherDir 'harness.ps1'
$fakeProcs = @(
    @{ ProcessId = 11; CommandLine = ('latchet.exe --json up --state-dir "' + $launcherState + '"') },
    @{ ProcessId = 12; CommandLine = ('latchet.exe --json up --state-dir "' + $launcherState + '2"') }
) | ConvertTo-Json -Compress
$harnessText = @"
function Get-CimInstance { param(`$ClassName, `$Filter, `$ErrorAction) ('$($fakeProcs -replace "'", "''")' | ConvertFrom-Json) }
function Stop-Process { param(`$Id, [switch]`$Force, `$ErrorAction) Add-Content -LiteralPath '$launcherDir/stopped' -Value `$Id }
function Wait-Process { param(`$Id, `$Timeout, `$ErrorAction) }
function Stop-ScheduledTask { param(`$TaskName, `$TaskPath, `$ErrorAction) }
& '$launcherFile' -Operation Stop -ResultPath '$launcherDir/result.json'
"@
[IO.File]::WriteAllText($harness, $harnessText)
# The launcher runs `latchet.exe` from its own folder; a stub that answers like an old node.
[IO.File]::WriteAllText((Join-Path $launcherDir 'latchet.exe'), "#!/bin/sh`necho '{""error"":{""code"":""version_unsupported""}}'`nexit 1`n")
$launcherOk = $false
if ($IsWindows -eq $false) {
    & chmod +x (Join-Path $launcherDir 'latchet.exe')
    & (Get-Process -Id $PID).Path -NoProfile -File $harness | Out-Null
    $resultText = if (Test-Path -LiteralPath "$launcherDir/result.json") { (Get-Content -LiteralPath "$launcherDir/result.json" -Raw).Trim() } else { '' }
    $stoppedIds = if (Test-Path -LiteralPath "$launcherDir/stopped") { (Get-Content -LiteralPath "$launcherDir/stopped") -join ',' } else { '' }
    $launcherOk = ($resultText -eq '{"stopped":true}' -and $stoppedIds -eq '11')
    if ($launcherOk) { Write-Output 'PASS the written launcher stops an old node by itself' } else { Write-Output "FAIL launcher stop: result '$resultText' stopped '$stoppedIds'"; $failures++ }
} else {
    Write-Output 'SKIP the launcher stop test needs a Unix shell for the latchet stand-in'
}
# The release signature: keys the local ssh-keygen cannot read (OpenSSH before
# 8.2 and the ED25519-SK release key) fall back to the checksum alone, but a
# downloaded signature never decides that. Needs a Unix shell for the stand-in.
$sigDir = Join-Path $root 'sig'
[void][IO.Directory]::CreateDirectory($sigDir)
$sums = Join-Path $sigDir 'SHA256SUMS'
[IO.File]::WriteAllText($sums, "sums`n")
$realKeygen = Get-Command ssh-keygen -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if ($realKeygen) {
    $keyFile = Join-Path $sigDir 'key'
    & $realKeygen.Source -q -t ed25519 -N '' -f $keyFile | Out-Null
    $pub = (Get-Content -LiteralPath "$keyFile.pub" -Raw).Trim().Split(' ')
    $signers = 'id namespaces="latchet-release" ' + $pub[0] + ' ' + $pub[1]
    $sig = Join-Path $sigDir 'SHA256SUMS.sig'
    & $realKeygen.Source -Y sign -f $keyFile -n latchet-release $sums | Out-Null
    # PowerShell on Linux and macOS does not hand a redirected input file to the
    # program byte for byte, so a matching signature is only checked on Windows.
    if ($IsWindows -ne $false) {
        $good = Get-LatchetSignatureResult -SshKeygen $realKeygen.Source -Signers $signers -Sums $sums -Signature "$sums.sig" -Folder $sigDir
        if ($good -eq 'verified') { Write-Output 'PASS a matching signature verifies' } else { Write-Output "FAIL matching signature: $good"; $failures++ }
    } else {
        Write-Output 'SKIP a matching signature is only checked on Windows'
    }
    # A signature forged to name an unknown key type (what makes any OpenSSH
    # print "unknown or unsupported key type") must fail, not skip the check.
    $body = [Convert]::ToBase64String(([byte[]][Text.Encoding]::ASCII.GetBytes('SSHSIG')) + [byte[]](0, 0, 0, 1) + [byte[]](0, 0, 0, 13, 0, 0, 0, 9) + [Text.Encoding]::ASCII.GetBytes('ssh-bogus') + [byte[]](0, 0, 0, 0))
    [IO.File]::WriteAllText($sig, "-----BEGIN SSH SIGNATURE-----`n$body`n-----END SSH SIGNATURE-----`n")
    $forged = Get-LatchetSignatureResult -SshKeygen $realKeygen.Source -Signers $signers -Sums $sums -Signature $sig -Folder $sigDir
    if ($forged -eq 'mismatch') { Write-Output 'PASS a signature forged with an unknown key type fails' } else { Write-Output "FAIL forged signature: $forged"; $failures++ }
} else {
    Write-Output 'SKIP the real ssh-keygen checks need ssh-keygen on PATH'
}
if ($IsWindows -eq $false) {
    $fake = Join-Path $sigDir 'old-keygen'
    [IO.File]::WriteAllText($fake, "#!/bin/sh`ncase `$1 in -l) echo 'not a public key file.' >&2; exit 255 ;; esac`necho 'Couldn''t parse signature blob: unknown or unsupported key type' >&2; exit 255`n")
    & chmod +x $fake
    $old = Get-LatchetSignatureResult -SshKeygen $fake -Signers 'id namespaces="latchet-release" sk-ssh-ed25519@openssh.com AAAA' -Sums $sums -Signature $sig -Folder $sigDir
    if ($old -eq 'unsupported') { Write-Output 'PASS keys this ssh-keygen cannot read fall back to the checksum' } else { Write-Output "FAIL old ssh-keygen: $old"; $failures++ }
    $readable = Join-Path $sigDir 'readable-keygen'
    [IO.File]::WriteAllText($readable, "#!/bin/sh`ncase `$1 in -l) exit 0 ;; esac`necho 'Couldn''t parse signature blob: unknown or unsupported key type' >&2; exit 255`n")
    & chmod +x $readable
    $stillFails = Get-LatchetSignatureResult -SshKeygen $readable -Signers 'id namespaces="latchet-release" sk-ssh-ed25519@openssh.com AAAA' -Sums $sums -Signature $sig -Folder $sigDir
    if ($stillFails -eq 'mismatch') { Write-Output 'PASS the words "unknown key type" in the output do not skip the check' } else { Write-Output "FAIL output decides: $stillFails"; $failures++ }
}
# The startup script keeps daemon.log under a size limit and waits longer
# between starts while the node keeps failing fast.
$launcherStart = $text.IndexOf('# The log stays open for appending')
$launcherEnd = $text.IndexOf("Remove-Item Env:LATCHET_JOIN -ErrorAction SilentlyContinue`nswitch")
if ($launcherStart -lt 0 -or $launcherEnd -le $launcherStart) { throw 'get.ps1 no longer has the startup script functions this test reads.' }
. ([scriptblock]::Create($text.Substring($launcherStart, $launcherEnd - $launcherStart)))
$delay = 2
$steps = foreach ($i in 1..8) { $delay = Get-LatchetRestartDelay -Previous $delay -RanSeconds 1; $delay }
if (($steps -join ',') -eq '4,8,16,32,60,60,60,60') { Write-Output 'PASS the wait doubles up to 60 seconds' } else { Write-Output "FAIL backoff steps: $($steps -join ',')"; $failures++ }
if ((Get-LatchetRestartDelay -Previous 60 -RanSeconds 61) -eq 2) { Write-Output 'PASS the wait resets after a stable run' } else { Write-Output 'FAIL no reset after a stable run'; $failures++ }
$daemonLog = Join-Path $root 'daemon.log'
[IO.File]::WriteAllText($daemonLog, 'x' * 1000)
$writer = Limit-LatchetLog $daemonLog $null
if ((Test-Path -LiteralPath $daemonLog) -and -not (Test-Path -LiteralPath "$daemonLog.1") -and -not $writer) { Write-Output 'PASS a small log is kept' } else { Write-Output 'FAIL a small log was rotated'; $failures++ }
# The log is held open by one writer that flushes every line, and a rotation
# closes it before the file moves.
Remove-Item -LiteralPath $daemonLog -ErrorAction SilentlyContinue
$writer = Open-LatchetLog $daemonLog
$writer.WriteLine('first line')
$seen = Get-Content -LiteralPath $daemonLog -Raw
if ($seen -match 'first line') { Write-Output 'PASS a line is readable while the log stays open' } else { Write-Output 'FAIL the line was not flushed'; $failures++ }
$writer.WriteLine('big' * 400000)
$writer = Limit-LatchetLog $daemonLog $writer
$writer.WriteLine('after rotation')
$writer.Dispose()
$rotated = (Get-Item -LiteralPath "$daemonLog.1").Length
$fresh = Get-Content -LiteralPath $daemonLog -Raw
if ($rotated -gt 1MB -and $fresh -match 'after rotation' -and $fresh -notmatch 'first line') { Write-Output 'PASS a log over 1 MiB moves to daemon.log.1 and a new one is opened' } else { Write-Output "FAIL the big log was not rotated ($rotated, $fresh)"; $failures++ }
if ($text -match '\$writer\.WriteLine\(\[string\]\$_\)') { Write-Output 'PASS stderr goes to the log, appended' } else { Write-Output 'FAIL the startup script does not append stderr to the log'; $failures++ }
if ($text -notmatch 'Add-Content') { Write-Output 'PASS the startup script does not reopen the log for every line' } else { Write-Output 'FAIL Add-Content is still used'; $failures++ }
# Only a start the installer asked for fails fast; a start at boot retries.
if ($text -match 'Test-Path -LiteralPath \$firstStartFile' -and $text -match "WriteAllText\(.firstStart, ''\)" -and $text -notmatch '\$first = \$true') { Write-Output 'PASS only a start with the first-start file fails fast' } else { Write-Output 'FAIL the fast failure is not tied to the first-start file'; $failures++ }
# The installer's own text comes from the root of the syntax tree, so it is
# whole under a file, a script block and `irm | iex`.
$selfStart = $text.IndexOf('function Get-LatchetSelfText')
$selfEnd = $text.IndexOf("`n}`n", $selfStart) + 3
if ($selfStart -lt 0 -or $selfEnd -le $selfStart) { throw 'get.ps1 no longer has Get-LatchetSelfText.' }
$selfFunction = $text.Substring($selfStart, $selfEnd - $selfStart)
$probeText = "[CmdletBinding()]`nparam([string]`$Key)`n" + $selfFunction + "`nfunction Invoke-LatchetElevated { }`nGet-LatchetSelfText`n"
$viaBlock = & ([scriptblock]::Create($probeText))
$viaBlockOk = ($viaBlock -join "`n").Trim() -eq $probeText.Trim()
Set-Content -LiteralPath (Join-Path $root 'probe.ps1') -Value $probeText -NoNewline
$viaFile = & (Join-Path $root 'probe.ps1')
$viaFileOk = ($viaFile -join "`n").Trim() -eq $probeText.Trim()
$viaIex = $probeText | Invoke-Expression
$viaIexOk = ($viaIex -join "`n").Trim() -eq $probeText.Trim()
if ($viaBlockOk -and $viaFileOk -and $viaIexOk) { Write-Output 'PASS the installer reads its whole text under a script block, a file and iex' } else { Write-Output "FAIL self text: block=$viaBlockOk file=$viaFileOk iex=$viaIexOk"; $failures++ }
# Inside a caller's text the root is not the installer and must be refused.
$wrapperRefused = 0
foreach ($wrapper in @("& { $probeText } -Key x; Write-Output other", "Write-Output before; & { $probeText }", "& {`n$probeText`n} -Key x")) {
    try { $null = $wrapper | Invoke-Expression } catch { if ($_.Exception.Message -match '^This installer cannot run inside another script block\.') { $wrapperRefused++ } }
    try { $null = & ([scriptblock]::Create($wrapper)) } catch { if ($_.Exception.Message -match '^This installer cannot run inside another script block\.') { $wrapperRefused++ } }
}
if ($wrapperRefused -eq 6) { Write-Output 'PASS the installer refuses to run inside a wrapping script' } else { Write-Output "FAIL wrapped forms refused: $wrapperRefused of 6"; $failures++ }
# The function defined without a param block, as a nested definition, is no installer.
$noParam = $selfFunction + "`nfunction Invoke-LatchetElevated { }`nGet-LatchetSelfText`n"
try { $null = $noParam | Invoke-Expression; Write-Output 'FAIL a text without a param block was accepted'; $failures++ } catch { Write-Output 'PASS a text without a param block is refused' }
$nested = "[CmdletBinding()]`nparam([string]`$Key)`n" + $selfFunction + "`n& { function Invoke-LatchetElevated { }; Get-LatchetSelfText }`n"
try { $null = $nested | Invoke-Expression; Write-Output 'FAIL a nested definition was accepted'; $failures++ } catch { Write-Output 'PASS a nested definition is refused' }
if ($text -notmatch 'Assert-LatchetSelfText' -and $text -notmatch 'through iex') { Write-Output 'PASS iex is not refused' } else { Write-Output 'FAIL iex is still refused'; $failures++ }
if ($text -match 'Join-Path \$env:SystemRoot "\$systemFolder\\OpenSSH\\ssh-keygen\.exe"' -and $text -match "Is64BitOperatingSystem -and -not \[Environment\]::Is64BitProcess\) \{ 'Sysnative' \}") { Write-Output 'PASS ssh-keygen from the system folder (Sysnative for 32-bit) is preferred over PATH' } else { Write-Output 'FAIL ssh-keygen lookup'; $failures++ }
# A failed task start must not leave the first-start marker behind.
if ($text -match '(?s)try \{\s+Start-ScheduledTask[^}]*\} catch \{\s+Remove-Item -LiteralPath \$firstStart[^}]*\bthrow\b') { Write-Output 'PASS a failed task start removes the first-start marker' } else { Write-Output 'FAIL the marker stays after a failed start'; $failures++ }
# The error in the daemon's last output is surfaced in its own words.
$functionStart = $text.IndexOf('function Get-LatchetDaemonError')
$functionEnd = $text.IndexOf('$script:printed = $false')
if ($functionStart -lt 0 -or $functionEnd -le $functionStart) { throw 'get.ps1 no longer has Get-LatchetDaemonError.' }
. ([scriptblock]::Create($text.Substring($functionStart, $functionEnd - $functionStart)))
$logPath = Join-Path $root 'daemon.log'
Set-Content -LiteralPath $logPath -Value @('{"event":"starting"}', '{"code":"state_old","message":"The node state in X was written by an older Latchet.","hint":"Remove this node, then join again."}')
$message = Get-LatchetDaemonError $logPath
if ($message -eq ('The node state in X was written by an older Latchet.' + [Environment]::NewLine + 'Remove this node, then join again.')) { Write-Output 'PASS state_old is surfaced as the daemon said it' } else { Write-Output "FAIL state_old message: $message"; $failures++ }
Set-Content -LiteralPath $logPath -Value @('{"code":"join_secret_revoked","message":"The join key was revoked.","hint":"Ask an administrator for a new join key."}', 'not json')
if ((Get-LatchetDaemonError $logPath) -eq ('The join key was revoked.' + [Environment]::NewLine + 'Ask an administrator for a new join key.')) { Write-Output 'PASS other errors are surfaced too' } else { Write-Output 'FAIL other error not surfaced'; $failures++ }
Set-Content -LiteralPath $logPath -Value @('{"event":"starting"}', 'not json')
if ($null -eq (Get-LatchetDaemonError $logPath)) { Write-Output 'PASS output without an error gives nothing' } else { Write-Output 'FAIL an error was read from output without one'; $failures++ }
# The layout of what the installer prints: paragraphs with a blank line between
# them, commands on their own indented line with nothing after them.
$resultStart = $text.IndexOf('$script:printed = $false')
$resultEnd = $text.IndexOf('function Wait-LatchetStatus')
if ($resultStart -lt 0 -or $resultEnd -le $resultStart) { throw 'get.ps1 no longer has the output functions this test reads.' }
. ([scriptblock]::Create($text.Substring($resultStart, $resultEnd - $resultStart)))
$exe = 'C:\Program Files\Latchet\latchet.exe'
$state = 'C:\ProgramData\Latchet\state'
function Layout($label, $expected, [scriptblock]$run) {
    $script:printed = $false
    $lines = @(& $run | ForEach-Object { "$_" })
    $shown = $lines -join "`n"
    if (($expected -join "`n") -eq $shown) { Write-Output "PASS layout: $label" } else { Write-Output "FAIL layout: $label"; Write-Output $shown; $script:failures++ }
    Write-Output '--- output ---'
    $lines | ForEach-Object { Write-Output "| $_" }
    Write-Output '--------------'
}
$registered = $false; $proxyHint = $false; $tunOn = $false; $networkName = ''; $nodeName = ''; $oldVersion = ''; $newVersion = '0.1.0'
$status = [pscustomobject]@{ name = 'laptop' }
Layout 'key install, system service' @(
    'Installed Latchet 0.1.0.', 'Connected as laptop.', '', 'The node starts at boot. To stop it:', '',
    '    & "C:\Program Files\Latchet\latchet.exe" down --state-dir "C:\ProgramData\Latchet\state"') {
    Write-LatchetResult $status
    Write-LatchetParagraph 'The node starts at boot. To stop it:'
    Write-LatchetCommand ('& "{0}" down --state-dir "{1}"' -f $exe, $state)
}
function Get-LatchetProxyNote { 'Browsers on this machine can now open private DNS names through the local proxy.' }
$oldVersion = '0.1.0-rc.1'; $newVersion = '0.1.0-rc.2'
$networkName = 'staging'; $nodeName = 'desk'; $proxyHint = $true
Layout 'account login, name taken, local proxy' @(
    'Upgraded Latchet from 0.1.0-rc.1 to 0.1.0-rc.2.', 'Connected to staging as laptop.', 'The name desk was taken, so this node got laptop.', '',
    'Browsers on this machine can now open private DNS names through the local proxy.', '',
    'The node runs in the background. To stop it:', '',
    '    & "C:\Program Files\Latchet\latchet.exe" down --state-dir "C:\ProgramData\Latchet\state"') {
    Write-LatchetResult $status
    Write-LatchetParagraph 'The node runs in the background. To stop it:'
    Write-LatchetCommand ('& "{0}" down --state-dir "{1}"' -f $exe, $state)
}
$proxyHint = $false; $tunOn = $true; $networkName = ''; $nodeName = ''; $oldVersion = ''; $newVersion = '0.1.0'
$status = [pscustomobject]@{ name = 'laptop'; access = @{ mode = 'tun' } }
Layout 'TUN install' @(
    'Installed Latchet 0.1.0.', 'Connected as laptop.', '',
    'Reach other nodes by name, for example:', '',
    '    ping NAME', '',
    'Publish a port so others can reach it:', '',
    '    & "C:\Program Files\Latchet\latchet.exe" expose add PORT --state-dir "C:\ProgramData\Latchet\state"', '',
    'The node starts at boot. To stop it:', '',
    '    & "C:\Program Files\Latchet\latchet.exe" down --state-dir "C:\ProgramData\Latchet\state"') {
    Write-LatchetResult $status
    Write-LatchetParagraph 'The node starts at boot. To stop it:'
    Write-LatchetCommand ('& "{0}" down --state-dir "{1}"' -f $exe, $state)
}
Layout 'TUN unavailable' @(
    'Installed Latchet 0.1.0.', 'Connected as laptop.', '',
    'TUN is off. The device is unavailable.', '',
    'Browsers on this machine can now open private DNS names through the local proxy.') {
    Write-LatchetResult ([pscustomobject]@{ name = 'laptop'; access = @{ mode = 'local-proxy'; reason = 'The device is unavailable.' } })
}
$status = [pscustomobject]@{ name = 'laptop'; access = @{ mode = 'local-proxy' } }
$tunOn = $false; $proxyHint = $true; $User = $true; $oldVersion = ''; $newVersion = '0.1.0'
Layout 'user install, local proxy reports browser readiness' @(
    'Installed Latchet 0.1.0.', 'Connected as laptop.', '',
    'Browsers on this machine can now open private DNS names through the local proxy.') {
    Write-LatchetResult $status
}
function Get-LatchetProxyNote { '' }
Layout 'local proxy fallback when note is unavailable' @(
    'Installed Latchet 0.1.0.', 'Connected as laptop.', '',
    'Check browser proxy status and addresses:', '',
    '    & "C:\Program Files\Latchet\latchet.exe" local-proxy --state-dir "C:\ProgramData\Latchet\state"') {
    Write-LatchetResult $status
}
$status = [pscustomobject]@{ name = 'laptop'; access = @{ mode = 'none' } }
$User = $false; $proxyHint = $false
$tunOn = $false
$oldVersion = '0.1.0'; $newVersion = '0.1.0'
$registered = $true; $networkName = ''; $proxyHint = $false
Layout 'upgrade says nothing about the name' @(
    'Latchet 0.1.0 is already installed.', 'Connected as laptop.', '',
    'The node starts at boot. To stop it:', '',
    '    & "C:\Program Files\Latchet\latchet.exe" down --state-dir "C:\ProgramData\Latchet\state"') {
    Write-LatchetResult $status
    Write-LatchetParagraph 'The node starts at boot. To stop it:'
    Write-LatchetCommand ('& "{0}" down --state-dir "{1}"' -f $exe, $state)
}
# Which state folder an install uses, and which one it moves to.
$placeStart = $text.IndexOf('$state = Join-Path $installDir')
$placeEnd = $text.IndexOf('$exe = Join-Path $installDir')
if ($placeStart -lt 0 -or $placeEnd -le $placeStart) { throw 'get.ps1 no longer has the state folder choice this test reads.' }
$placeSource = $text.Substring($placeStart, $placeEnd - $placeStart).Replace("[Environment]::GetFolderPath('CommonApplicationData')", '$programData')
$place = [scriptblock]::Create("param(`$installDir, `$programData, [bool]`$User, `$Version)`n$placeSource`n`$state; `$machineState; `$stateNeedsName")
$moveStart = $text.IndexOf('function Move-LatchetState')
$moveEnd = $text.IndexOf('function Invoke-LatchetTaskCommand')
. ([scriptblock]::Create($text.Substring($moveStart, $moveEnd - $moveStart)))
$placeRoot = Join-Path $root 'place'
$placeInstall = Join-Path $placeRoot 'program'
$placeData = Join-Path $placeRoot 'data'
$placeOld = Join-Path $placeInstall 'state'
$placeNew = Join-Path $placeData 'Latchet\state'
[void][IO.Directory]::CreateDirectory($placeInstall)
[void][IO.Directory]::CreateDirectory((Split-Path -Parent $placeNew))
function Place($label, [bool]$user, $version, $expectedState, $expectedMachine, [bool]$expectedName = $false) {
    $got = @(& $place $placeInstall $placeData $user $version)
    if ($got[0] -eq $expectedState -and $got[1] -eq $expectedMachine -and $got[2] -eq $expectedName) { Write-Output "PASS state folder: $label" } else { Write-Output "FAIL state folder: $label gave $($got -join ' | ')"; $script:failures++ }
}
Place 'a new system install uses ProgramData' $false '' $placeNew $placeNew
Place 'a pinned earlier release keeps the old folder' $false '0.2.6' $placeOld ''
Place 'a user install stays in its own folder' $true '' $placeOld ''
[void][IO.Directory]::CreateDirectory($placeOld)
[IO.File]::WriteAllText((Join-Path $placeOld 'state.json'), 'saved')
Place 'an upgrade starts from the old folder' $false '0.2.7' $placeOld $placeNew
Place '0.2.10 is not an earlier release' $false '0.2.10' $placeOld $placeNew
Move-LatchetState $placeOld $placeNew
if (-not (Test-Path -LiteralPath $placeOld) -and [IO.File]::ReadAllText((Join-Path $placeNew 'state.json')) -eq 'saved') { Write-Output 'PASS the state moves with its contents' } else { Write-Output 'FAIL the state did not move'; $failures++ }
Place 'a pinned earlier release keeps state that already moved' $false '0.2.6' $placeNew $placeNew $true
# The commands shown at the end are short when typing latchet runs this install,
# and name it in full when another copy could answer.
& {
    $full = '& "C:\Program Files\Latchet\latchet.exe" down --state-dir "C:\ProgramData\Latchet\state"'
    $User = $false; $otherCopy = $false; $onPath = $exe
    function Get-Command { if ($onPath) { [pscustomobject]@{ Source = $onPath } } }
    function Test-Path { $otherCopy }
    function Join-Path { param($Path, $ChildPath) "$Path\$ChildPath" }
    function CommandText($label, $expected) {
        $got = Get-LatchetCommandText 'down'
        if ($got -eq $expected) { Write-Output "PASS command text: $label" } else { Write-Output "FAIL command text: $label gave $got"; $script:failures++ }
    }
    $stateNeedsName = $false
    CommandText 'latchet on PATH is this install' 'latchet down'
    $stateNeedsName = $true
    CommandText 'an earlier release does not look in ProgramData' $full
    $stateNeedsName = $false
    $otherCopy = $true
    CommandText 'a second install exists' $full
    $otherCopy = $false; $onPath = 'C:\tools\latchet.exe'
    CommandText 'PATH finds another copy' $full
    $onPath = ''
    CommandText 'latchet is not on PATH' $full
    $elevatedBefore = $global:LatchetElevated
    $global:LatchetElevated = $true
    CommandText 'administrator window' 'latchet down'
    $global:LatchetElevated = $elevatedBefore
}
# A finished install reports success, whatever its last check returned.
if ($text.TrimEnd().EndsWith('$global:LASTEXITCODE = 0') -and $text -match "Get-LatchetCommandText 'down'\)\s+\`$global:LASTEXITCODE = 0\s+return") {
    Write-Output 'PASS a finished install sets exit code 0'
} else { Write-Output 'FAIL a finished install leaves the last exit code behind'; $failures++ }
$pathStart = $text.IndexOf('function Update-LatchetPath')
$pathEnd = $text.IndexOf('# Starts the administrator copy', $pathStart)
. ([scriptblock]::Create($text.Substring($pathStart, $pathEnd - $pathStart)))
$oldPath = $env:Path
try {
    $env:Path = 'C:\Tools;C:\Latchet-extra'
    Update-LatchetPath 'C:\Latchet' Process
    if ($env:Path -ne 'C:\Tools;C:\Latchet-extra;C:\Latchet') { throw 'The caller cannot find Latchet on PATH.' }
    $env:Path = 'C:\Tools;C:\LATCHET\;C:\Latchet-extra'
    Update-LatchetPath 'C:\Latchet' Process
    if ($env:Path -cne 'C:\Tools;C:\LATCHET\;C:\Latchet-extra') { throw 'Reinstall changed an existing PATH entry.' }
    Update-LatchetPath 'C:\Latchet' Process -Remove
    if ($env:Path -ne 'C:\Tools;C:\Latchet-extra') { throw 'Removing Latchet changed other PATH entries.' }
    Write-Output 'PASS ps1 path: the caller sees the install once and keeps other entries'
} finally {
    $env:Path = $oldPath
}
# Later blocks that change a stored PATH get an empty stand-in for the registry.
function Open-LatchetEnvironmentKey {
    $key = [pscustomobject]@{}
    $key | Add-Member -MemberType ScriptMethod -Name GetValue -Value { param($n, $d) $d }
    $key | Add-Member -MemberType ScriptMethod -Name SetValue -Value { } -PassThru
}
# The account the daemon may grant its pipe to is one account SID and nothing else.
$sidStart = $text.IndexOf('# True for the text of one local, domain or Microsoft Entra account SID')
$sidEnd = $text.IndexOf('# Starts the administrator copy of the installer.')
if ($sidStart -lt 0 -or $sidEnd -le $sidStart) { throw 'get.ps1 no longer has the account SID check this test reads.' }
. ([scriptblock]::Create($text.Substring($sidStart, $sidEnd - $sidStart)))
$goodSids = @('S-1-5-21-1004336348-1177238915-682003330-1001', 'S-1-5-21-1-2-3-500', 'S-1-12-1-3456789012-1234567890-2345678901-3456789012')
$badSids = @('', 'garbage', 'S-1-1-0', 'S-1-5-4', 'S-1-5-11', 'S-1-5-18', 'S-1-5-32-544', 'S-1-5-32-545', 'S-1-5-21-1-2-3-513',
    'S-1-5-21-1-2-3', 'S-1-5-21-1-2-3-1001-5', 'S-1-5-21-1004336348-1177238915-682003330-1001;(A;;GA;;;WD)',
    'S-1-5-21-1-2-3-1001)(A;;GA;;;WD', 'D:(A;;GA;;;WD)', 's-1-5-21-1-2-3-1001', ' S-1-5-21-1-2-3-1001', "S-1-5-21-1-2-3-1001`n",
    'S-1-5-21-01-2-3-1001', 'S-1-5-21-4294967296-2-3-1001', "S-1-5-21-1-2-3-1001`nS-1-1-0")
$wrongSids = @($goodSids | Where-Object { -not (Test-LatchetAccountSid $_) }) + @($badSids | Where-Object { Test-LatchetAccountSid $_ })
if ($wrongSids.Count -eq 0) { Write-Output 'PASS account SID check: accounts accepted, groups and other text refused' } else { Write-Output "FAIL account SID check: $($wrongSids -join ' | ')"; $failures++ }

# A system install records the account that started the installer, as the
# administrator copy was told, and keeps an earlier record when run as SYSTEM.
$recordStart = $text.IndexOf('    # The account that started the installer controls the node from a normal')
$recordEnd = $text.IndexOf('    [IO.File]::WriteAllText($launcher, $launcherSource.Replace', $recordStart)
if ($recordStart -lt 0 -or $recordEnd -le $recordStart) { throw 'get.ps1 no longer has the operator record this test reads.' }
$recordBlock = [scriptblock]::Create("param(`$state)`n" + $text.Substring($recordStart, $recordEnd - $recordStart))
$recordState = Join-Path $root 'record-state'
$recordFile = Join-Path $recordState 'operator.sid'
$global:LatchetCallerSid = $goodSids[0]
& $recordBlock $recordState
$first = if (Test-Path -LiteralPath $recordFile) { [IO.File]::ReadAllText($recordFile) } else { '' }
$global:LatchetCallerSid = $goodSids[1]
& $recordBlock $recordState
$second = [IO.File]::ReadAllText($recordFile)
$global:LatchetCallerSid = 'S-1-5-18'
& $recordBlock $recordState
$kept = [IO.File]::ReadAllText($recordFile)
$global:LatchetCallerSid = 'S-1-5-21-1-2-3-1001;(A;;GA;;;WD)'
& $recordBlock $recordState
$injected = [IO.File]::ReadAllText($recordFile)
$global:LatchetCallerSid = $goodSids[0]
$env:LATCHET_UPDATE_PID = '1'
& $recordBlock $recordState
$updated = [IO.File]::ReadAllText($recordFile)
Remove-Item Env:LATCHET_UPDATE_PID
Remove-Variable LatchetCallerSid -Scope Global
if ($updated -ceq $goodSids[1] -and $first -ceq $goodSids[0] -and $second -ceq $goodSids[1] -and $kept -ceq $goodSids[1] -and $injected -ceq $goodSids[1]) {
    Write-Output 'PASS operator record: the caller is recorded, a rerun replaces it, SYSTEM, malformed values and an update keep it'
} else {
    Write-Output "FAIL operator record: '$first' '$second' '$kept' '$injected' '$updated'"; $failures++
}

# `latchet update` and scripts learn from this session that the administrator
# window failed.
$outcomeStart = $text.IndexOf('        $code = Invoke-LatchetElevated')
$outcomeEnd = $text.IndexOf('        if ($runAsFile) { exit $code }')
if ($outcomeStart -lt 0 -or $outcomeEnd -le $outcomeStart) { throw 'get.ps1 no longer has the administrator window outcome this test reads.' }
$outcome = [scriptblock]::Create("param(`$result)`nfunction Invoke-LatchetElevated { `$result }`nfunction Update-LatchetPath {}`n" + $text.Substring($outcomeStart, $outcomeEnd - $outcomeStart))
$failedBefore = $global:LatchetFailed
$global:LatchetFailed = $false
[void](& $outcome 0)
$afterSuccess = $global:LatchetFailed
[void](& $outcome 1)
$afterFailure = $global:LatchetFailed
$global:LatchetFailed = $failedBefore
if (-not $afterSuccess -and $afterFailure) { Write-Output 'PASS a failed administrator window counts as a failed install' } else { Write-Output "FAIL administrator window outcome: '$afterSuccess' '$afterFailure'"; $failures++ }

# Without administrator rights the installer starts an administrator copy of itself:
# a private file, the options passed on, the key kept off the command line, and
# the file removed afterwards. Windows only: it uses file ACLs.
if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
    $elevStart = $text.IndexOf('# Starts the administrator copy of the installer.')
    $elevEnd = $text.IndexOf('if (-not $User) {', $elevStart)
    if ($elevStart -lt 0 -or $elevEnd -le $elevStart) { throw 'get.ps1 no longer has the elevation block this test reads.' }
    . ([scriptblock]::Create($text.Substring($elevStart, $elevEnd - $elevStart)))
    $script:seen = $null
    function Start-LatchetElevated {
        param([string]$FilePath, [string[]]$ArgumentList)
        $encoded = $ArgumentList[$ArgumentList.IndexOf('-EncodedCommand') + 1]
        $command = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($encoded))
        $file = [regex]::Match($command, "ReadAllBytes\('([^']+)'\)").Groups[1].Value.Replace([string][char]0x2019 + [char]0x2019, [string][char]0x2019)
        $script:seen = @{
            Arguments = ($ArgumentList -join ' '); Command = $command; File = $file
            FileExisted = (Test-Path -LiteralPath $file); Join = $env:LATCHET_JOIN
            KeyFile = (Join-Path (Split-Path $file) 'key')
        }
        $script:seen.KeyText = if (Test-Path -LiteralPath $script:seen.KeyFile) { [IO.File]::ReadAllText($script:seen.KeyFile) } else { '' }
        [pscustomobject]@{ ExitCode = 7 }
    }
    # The folder name, a value and the settings all carry curly quotes, which
    # PowerShell reads as quotes; the command has to stay valid and keep the text.
    $quoted = [string][char]0x2019
    $oldTemp = @{ TMP = $env:TMP; TEMP = $env:TEMP }
    $tempRoot = Join-Path $root ('user' + $quoted + 's temp')
    [void][IO.Directory]::CreateDirectory($tempRoot)
    $env:TMP = $tempRoot; $env:TEMP = $tempRoot
    $env:LATCHET_DOWNLOAD_BASE = 'https://example.test/' + $quoted + 'x'
    $env:LATCHET_LOGIN_SERVER = 'https://login.example.test'
    $env:LATCHET_VERSION = '0.1.0-rc.9'
    $secret = 'latchet1.SECRETVALUE'
    $oldJoinEnv = $env:LATCHET_JOIN
    Remove-Item Env:LATCHET_JOIN -ErrorAction SilentlyContinue
    $bound = @{ Key = $secret; Name = "o'hara$quoted"; Version = '0.1.0-rc.1'; Tun = [switch]$true; Router = [switch]$false }
    $code = Invoke-LatchetElevated -ScriptText 'Write-Output hi' -Bound $bound -JoinKey $secret
    $ok = $code -eq 7 -and $script:seen.FileExisted -and $script:seen.KeyText -eq $secret -and $null -eq $script:seen.Join
    if ($ok) { Write-Output 'PASS the administrator copy gets a file, the key in a private key file, and its exit code comes back' } else { Write-Output 'FAIL administrator copy start'; $failures++ }
    if ($script:seen.Arguments -notlike "*$secret*" -and $script:seen.Command -notlike "*$secret*") { Write-Output 'PASS the key is not on the command line' } else { Write-Output 'FAIL the key is on the command line'; $failures++ }
    $callerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    if ((Test-LatchetAccountSid $callerSid) -and $script:seen.Command -like "*`$global:LatchetCallerSid = '$callerSid'*") { Write-Output 'PASS the window learns which account started the installer' } else { Write-Output "FAIL the caller account $callerSid did not go to the window"; $failures++ }
    if ($script:seen.Command -like "*'Name'='o''hara$quoted$quoted'*" -and $script:seen.Command -like "*'Version'='0.1.0-rc.1'*" -and $script:seen.Command -like "*'Tun'=`$true*" -and $script:seen.Command -notlike "*Router*" -and $script:seen.Command -notlike "*'Key'=*") {
        Write-Output 'PASS the options are passed on as given'
    } else { Write-Output 'FAIL the options were not passed on'; $failures++ }
    if ($script:seen.Arguments -like '*-Verb*' -or $script:seen.Command -notlike "*-ne '$([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes('Write-Output hi'))).Replace('-', ''))'*") { Write-Output 'FAIL the file hash is not in the command'; $failures++ } else { Write-Output 'PASS the command checks the file hash' }
    if (-not (Test-Path -LiteralPath (Split-Path $script:seen.File)) -and $null -eq $env:LATCHET_JOIN) { Write-Output 'PASS the folder with the key file is removed afterwards' } else { Write-Output 'FAIL leftovers after the administrator copy'; $failures++ }
    if ($script:seen.Command -like '*Remove-Item -LiteralPath*key*' -and $script:seen.Command.IndexOf('ReadAllText') -lt $script:seen.Command.IndexOf('Remove-Item')) { Write-Output 'PASS the window deletes the key file right after reading it' } else { Write-Output 'FAIL the window does not delete the key file'; $failures++ }
    # Windows PowerShell reports a declined prompt as a plain InvalidOperationException with a translated sentence.
    $parseErrors = $null
    [void][Management.Automation.Language.Parser]::ParseInput($script:seen.Command, [ref]$null, [ref]$parseErrors)
    if (-not $parseErrors -and $script:seen.Command.Contains($tempRoot.Replace($quoted, $quoted + $quoted))) { Write-Output 'PASS curly quotes in a path or value keep the command valid' } else { Write-Output 'FAIL the command breaks on curly quotes'; $failures++ }
    if ($script:seen.Command -like "*`$env:LATCHET_DOWNLOAD_BASE = 'https://example.test/$quoted$quoted" + "x'*" -and $script:seen.Command -like "*`$env:LATCHET_LOGIN_SERVER = 'https://login.example.test'*" -and $script:seen.Command -like "*`$env:LATCHET_VERSION = '0.1.0-rc.9'*") { Write-Output 'PASS the installer settings of the session go to the window' } else { Write-Output 'FAIL the installer settings did not go to the window'; $failures++ }
    function Start-LatchetElevated { throw (New-Object InvalidOperationException('The operation was canceled by the user.')) }
    $message = ''
    try { [void](Invoke-LatchetElevated -ScriptText 'x' -Bound @{ Tun = [switch]$true } -JoinKey '') } catch { $message = $_.Exception.Message }
    if ($message -like '*declined*-User -LocalProxy*') { Write-Output 'PASS a declined prompt names the install without an adapter' } else { Write-Output "FAIL declined message: $message"; $failures++ }
    $env:TMP = $oldTemp.TMP; $env:TEMP = $oldTemp.TEMP
    Remove-Item Env:LATCHET_DOWNLOAD_BASE, Env:LATCHET_LOGIN_SERVER, Env:LATCHET_VERSION -ErrorAction SilentlyContinue
    if ($oldJoinEnv) { $env:LATCHET_JOIN = $oldJoinEnv }
} else {
    Write-Output 'SKIP the administrator copy needs Windows'
}
# Per-user retirement and PATH checks on system / user installs.
$retireStart = $text.IndexOf('# A system install replaces an earlier per-user install')
$retireEnd = $text.IndexOf('$launcherSource = @''')
if ($retireStart -lt 0 -or $retireEnd -le $retireStart) { throw 'get.ps1 no longer has Remove-LatchetUserInstall / Write-LatchetPathNote.' }
$retireBlock = $text.Substring($retireStart, $retireEnd - $retireStart)
. ([scriptblock]::Create($retireBlock))
if ($retireBlock -notmatch '&\s+\$prevExe' -and $retireBlock -notmatch 'Start-Process\b') {
    Write-Output 'PASS ps1 retire: never executes user-writable latchet.exe'
} else {
    Write-Output 'FAIL ps1 retire: still executes $prevExe'; $failures++
}
# Run the installer's task handoff with a user proxy holding the listening port.
$saveStart = $text.IndexOf('function Set-LatchetSettings')
$saveEnd = $text.IndexOf('# TUN mode on Windows', $saveStart)
. ([scriptblock]::Create($text.Substring($saveStart, $saveEnd - $saveStart)))
$taskStart = $text.LastIndexOf('    if ($tunOn) { Copy-Item')
$taskEnd = $text.LastIndexOf("} finally {")
$handoff = [scriptblock]::Create($text.Substring($taskStart, $taskEnd - $taskStart))
foreach ($timeout in $false, $true) {
    & {
        $installDir = $launcherDir
        $launcher = Join-Path $installDir 'task-test.ps1'
        $joinFile = Join-Path $installDir 'join.env'
        $Key = 'test'
        $registered = $false
        $previous = $null
        $Ephemeral = $false
        $LocalProxy = $true
        $proxyHint = $true
        $global:LatchetCallerLocalAppData = $root
        $global:LatchetCallerSid = 'S-1-5-21-1-2-3-1001'
        $state = Join-Path $installDir 'state'
        $tunOn = $false
        [void][IO.Directory]::CreateDirectory((Join-Path $root 'Latchet'))
        Set-Content (Join-Path $root 'Latchet/latchet.exe') 'user'
        $old = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
        $old.Start()
        $new = [Net.Sockets.TcpListener]::new($old.LocalEndpoint)
        $task = @{ running = $false; enabled = $false; proxy = $false }
        $exe = 'Invoke-TestLatchet'
        function Invoke-TestLatchet {
            if ($args[0] -eq 'set' -and $args[1] -eq 'local-proxy') { $task.proxy = $true }
            $global:LASTEXITCODE = 0
        }
        function New-ScheduledTaskAction {}
        function New-ScheduledTaskSettingsSet {}
        function New-ScheduledTaskTrigger {}
        function Register-ScheduledTask { $task.enabled = $true }
        function Start-ScheduledTask {
            $task.running = $true
            if ($task.proxy -and -not $timeout) { $new.Start() }
        }
        function Stop-ScheduledTask { $task.running = $false }
        function Unregister-ScheduledTask { $task.enabled = $false }
        function Invoke-LatchetTaskCommand {
            param($Operation)
            if ($Operation -eq 'Proxy') { $new.Start(); return @{ enabled = $true } }
            return @{ connected = -not $timeout; configured = $true }
        }
        function Remove-LatchetUserInstall { $old.Stop() }
        function Write-LatchetPathNote {}
        function Write-LatchetOtherDaemonWarning {}
        function Write-LatchetResult {}
        function Get-LatchetDaemonError {}
        try {
            $failure = ''
            try { & $handoff | Out-Null } catch { $failure = $_.Exception.Message }
            if ($timeout) {
                if ($failure -notlike '*Timed out*' -or $task.running -or $task.enabled -or -not $old.Server.IsBound) {
                    Write-Output "FAIL timed out migration left the new task or lost the old proxy: $failure"
                    $script:failures++
                }
            } elseif ($failure -or -not $new.Server.IsBound) {
                Write-Output "FAIL user proxy handoff: $failure"
                $script:failures++
            }
        } finally {
            $new.Stop()
            $old.Stop()
            Remove-Variable LatchetCallerLocalAppData, LatchetCallerSid -Scope Global
        }
    }
}
# Minimal valid PE header (MZ + e_lfanew=64 + PE\0\0).
$fakePeBytes = New-Object byte[] 68
$fakePeBytes[0] = 0x4D; $fakePeBytes[1] = 0x5A
$fakePeBytes[60] = 64
$fakePeBytes[64] = 0x50; $fakePeBytes[65] = 0x45; $fakePeBytes[66] = 0; $fakePeBytes[67] = 0
$sysDirTest = Join-Path $root 'sys-latchet'
$sysExeTest = Join-Path $sysDirTest 'latchet.exe'
[void][IO.Directory]::CreateDirectory($sysDirTest)
Set-Content -LiteralPath $sysExeTest -Value 'sys-bin'
# Our per-user latchet.exe (valid PE + installer state layout) is stopped and deleted; state stays.
$uApp = Join-Path $root 'local-ours'
$uLatchet = Join-Path $uApp 'Latchet'
$uState = Join-Path $uLatchet 'state'
$uExe = Join-Path $uLatchet 'latchet.exe'
[void][IO.Directory]::CreateDirectory($uState)
Set-Content -LiteralPath (Join-Path $uState 'state.json') -Value '{}'
[IO.File]::WriteAllBytes($uExe, $fakePeBytes)
$script:fakeProcesses = @([pscustomobject]@{ ProcessId = 77; CommandLine = ('latchet.exe --json up --state-dir "' + $uState + '"') })
$script:stopped = @()
$script:printed = $false
$backup = Join-Path $uState 'system-proxy.json'
Set-Content -LiteralPath $backup -Value '{}'
& {
    function Invoke-UserDown { $global:LASTEXITCODE = 1 }
    Remove-LatchetUserInstall -LocalAppData $uApp -SystemExe Invoke-UserDown -SystemDir $sysDirTest
}
if (-not (Test-Path -LiteralPath $uExe) -or $script:stopped.Count -or -not (Test-Path -LiteralPath $backup)) {
    Write-Output 'FAIL ps1 retire: failed proxy recovery must leave the user installation running'
    $failures++
}
Remove-Item -LiteralPath $backup
[IO.File]::WriteAllBytes($uExe, $fakePeBytes)
$script:stopped = @()
$out = (Remove-LatchetUserInstall -LocalAppData $uApp -SystemExe $sysExeTest -SystemDir $sysDirTest) -join ' '
if (-not (Test-Path -LiteralPath $uExe) -and (Test-Path -LiteralPath (Join-Path $uState 'state.json')) -and (($script:stopped -join ',') -eq '77') -and $out -like '*Removed the earlier per-user install of Latchet*') {
    Write-Output 'PASS ps1 retire: per-user latchet.exe stopped and removed, state kept'
} else {
    Write-Output "FAIL ps1 retire ours: exists=$(Test-Path -LiteralPath $uExe) stopped=$($script:stopped -join ',') out=$out"; $failures++
}
# A non-PE / executable script in the user folder is never executed, never throws, and stays with hint.
$uTrap = Join-Path $root 'local-trap'
$uTrapDir = Join-Path $uTrap 'Latchet'
$uTrapState = Join-Path $uTrapDir 'state'
$uTrapExe = Join-Path $uTrapDir 'latchet.exe'
$pwnMarker = Join-Path $root 'pwned'
[void][IO.Directory]::CreateDirectory($uTrapState)
Set-Content -LiteralPath (Join-Path $uTrapState 'state.json') -Value '{}'
[IO.File]::WriteAllText($uTrapExe, "#!/bin/sh`ntouch '$pwnMarker'`necho 'latchet 0.1.0'`n")
if ($IsWindows -eq $false) { & chmod +x $uTrapExe }
$script:printed = $false
$out = (Remove-LatchetUserInstall -LocalAppData $uTrap -SystemExe $sysExeTest -SystemDir $sysDirTest) -join ' '
if (-not (Test-Path -LiteralPath $pwnMarker) -and (Test-Path -LiteralPath $uTrapExe) -and $out -like '*was not installed by this script, so it was left alone*') {
    Write-Output 'PASS ps1 retire: non-PE file is never executed and stays with hint'
} else {
    Write-Output "FAIL ps1 retire trap: pwned=$(Test-Path -LiteralPath $pwnMarker) exists=$(Test-Path -LiteralPath $uTrapExe) out=$out"; $failures++
}
# A foreign valid PE with no Latchet metadata or installer state/log layout stays with hint.
$uOther = Join-Path $root 'local-other'
$uOtherDir = Join-Path $uOther 'Latchet'
$uOtherExe = Join-Path $uOtherDir 'latchet.exe'
[void][IO.Directory]::CreateDirectory($uOtherDir)
[IO.File]::WriteAllBytes($uOtherExe, $fakePeBytes)
$script:printed = $false
$out = (Remove-LatchetUserInstall -LocalAppData $uOther -SystemExe $sysExeTest -SystemDir $sysDirTest) -join ' '
if ((Test-Path -LiteralPath $uOtherExe) -and $out -like '*was not installed by this script, so it was left alone*') {
    Write-Output 'PASS ps1 retire: foreign PE stays with hint'
} else {
    Write-Output "FAIL ps1 retire other: $out"; $failures++
}
# Invalid LocalAppData paths (empty, relative, root, UNC, newline) do nothing cleanly.
$badLocals = @('', 'relative/path', '/', '//server/share', "/tmp/a`nb")
$badOk = $true
foreach ($badLocal in $badLocals) {
    $script:printed = $false
    $out = (Remove-LatchetUserInstall -LocalAppData $badLocal -SystemExe $sysExeTest -SystemDir $sysDirTest) -join ' '
    if ($out) { $badOk = $false; Write-Output "FAIL ps1 retire bad LocalAppData '$badLocal': $out"; $failures++ }
}
if ($badOk) { Write-Output 'PASS ps1 retire: invalid LocalAppData paths are ignored cleanly' }
# Deletion failure (e.g. locked file) is caught, prints a hint, and does not abort installation.
$uLocked = Join-Path $root 'local-locked'
$uLockedDir = Join-Path $uLocked 'Latchet'
$uLockedState = Join-Path $uLockedDir 'state'
$uLockedExe = Join-Path $uLockedDir 'latchet.exe'
[void][IO.Directory]::CreateDirectory($uLockedState)
Set-Content -LiteralPath (Join-Path $uLockedState 'state.json') -Value '{}'
[IO.File]::WriteAllBytes($uLockedExe, $fakePeBytes)
$lockedOut = & {
    function Remove-Item {
        param([string]$LiteralPath, [switch]$Force, $ErrorAction)
        throw [IO.IOException]::new('The process cannot access the file because it is being used by another process.')
    }
    $script:printed = $false
    (Remove-LatchetUserInstall -LocalAppData $uLocked -SystemExe $sysExeTest -SystemDir $sysDirTest) -join ' '
}
if ((Test-Path -LiteralPath $uLockedExe) -and $lockedOut -like '*Could not remove the earlier per-user copy*') {
    Write-Output 'PASS ps1 retire: deletion failure prints a hint without aborting'
} else {
    Write-Output "FAIL ps1 retire locked: exists=$(Test-Path -LiteralPath $uLockedExe) out=$lockedOut"; $failures++
}
# Probe failure is caught, prints a hint, and does not abort installation.
$probeOut = & {
    function Get-Item {
        param([string]$LiteralPath, [switch]$Force, $ErrorAction)
        if ($LiteralPath -eq $uLockedExe) { throw [UnauthorizedAccessException]::new('Access denied') }
        Microsoft.PowerShell.Management\Get-Item @PSBoundParameters
    }
    $script:printed = $false
    (Remove-LatchetUserInstall -LocalAppData $uLocked -SystemExe $sysExeTest -SystemDir $sysDirTest) -join ' '
}
if ((Test-Path -LiteralPath $uLockedExe) -and $probeOut -like '*Could not inspect*') {
    Write-Output 'PASS ps1 retire: probe failure prints a hint without aborting'
} else {
    Write-Output "FAIL ps1 retire probe error: out=$probeOut"; $failures++
}
if ($IsWindows -eq $false) {
    # A symlinked latchet.exe stays and prints a hint.
    $uLink = Join-Path $root 'local-link'
    $uLinkDir = Join-Path $uLink 'Latchet'
    $uLinkState = Join-Path $uLinkDir 'state'
    $uLinkExe = Join-Path $uLinkDir 'latchet.exe'
    $uTarget = Join-Path $root 'dev-latchet.exe'
    [void][IO.Directory]::CreateDirectory($uLinkState)
    Set-Content -LiteralPath (Join-Path $uLinkState 'state.json') -Value '{}'
    [IO.File]::WriteAllBytes($uTarget, $fakePeBytes)
    & ln -s $uTarget $uLinkExe
    $script:printed = $false
    $out = (Remove-LatchetUserInstall -LocalAppData $uLink -SystemExe $sysExeTest -SystemDir $sysDirTest) -join ' '
    if ((Test-Path -LiteralPath $uLinkExe) -and (Test-Path -LiteralPath $uTarget) -and $out -like '*was not installed by this script, so it was left alone*') {
        Write-Output 'PASS ps1 retire: symlinked exe stays with hint'
    } else {
        Write-Output "FAIL ps1 retire link: $out"; $failures++
    }
    # A symlinked Latchet directory is not traversed.
    $uDirReal = Join-Path $root 'real-latchet-dir'
    $uDirRealState = Join-Path $uDirReal 'state'
    $uDirRealExe = Join-Path $uDirReal 'latchet.exe'
    [void][IO.Directory]::CreateDirectory($uDirRealState)
    Set-Content -LiteralPath (Join-Path $uDirRealState 'state.json') -Value '{}'
    [IO.File]::WriteAllBytes($uDirRealExe, $fakePeBytes)
    $uDirLinkParent = Join-Path $root 'local-dirlink'
    [void][IO.Directory]::CreateDirectory($uDirLinkParent)
    & ln -s $uDirReal (Join-Path $uDirLinkParent 'Latchet')
    $script:printed = $false
    $out = (Remove-LatchetUserInstall -LocalAppData $uDirLinkParent -SystemExe $sysExeTest -SystemDir $sysDirTest) -join ' '
    if ((Test-Path -LiteralPath $uDirRealExe) -and $out -like '*was not installed by this script, so it was left alone*') {
        Write-Output 'PASS ps1 retire: symlinked Latchet folder stays with hint'
    } else {
        Write-Output "FAIL ps1 retire dirlink: $out"; $failures++
    }
    # A symlinked LocalAppData itself is ignored and never traversed.
    $uLocalReal = Join-Path $root 'real-localappdata'
    $uLocalRealState = Join-Path $uLocalReal 'Latchet/state'
    $uLocalRealExe = Join-Path $uLocalReal 'Latchet/latchet.exe'
    [void][IO.Directory]::CreateDirectory($uLocalRealState)
    Set-Content -LiteralPath (Join-Path $uLocalRealState 'state.json') -Value '{}'
    [IO.File]::WriteAllBytes($uLocalRealExe, $fakePeBytes)
    $uLocalLink = Join-Path $root 'link-localappdata'
    & ln -s $uLocalReal $uLocalLink
    $script:printed = $false
    $out = (Remove-LatchetUserInstall -LocalAppData $uLocalLink -SystemExe $sysExeTest -SystemDir $sysDirTest) -join ' '
    if ((Test-Path -LiteralPath $uLocalRealExe) -and -not $out) {
        Write-Output 'PASS ps1 retire: symlinked LocalAppData is ignored'
    } else {
        Write-Output "FAIL ps1 retire locallink: exists=$(Test-Path -LiteralPath $uLocalRealExe) out=$out"; $failures++
    }
}
# PATH checks with mocked Get-Command so they run on every OS.
$script:mockFound = $null
function Get-Command {
    param([string]$Name, [string]$CommandType, $ErrorAction)
    if ($Name -eq 'latchet') { return $script:mockFound }
    if ($Name -eq 'Get-ScheduledTask') { return $null }
    Microsoft.PowerShell.Core\Get-Command @PSBoundParameters
}
$userExeTest = Join-Path $root 'user-latchet/latchet.exe'
$userDirTest = Split-Path -Parent $userExeTest
$otherExeTest = Join-Path $root 'other/latchet.exe'
$script:mockFound = [pscustomobject]@{ Source = $otherExeTest }
$script:printed = $false
$out = (Write-LatchetPathNote -IsUser $false -IsEphemeral $false -InstalledExe $sysExeTest -InstalledDir $sysDirTest -SystemDir $sysDirTest) -join ' '
if ($out -like "*Typing latchet runs $otherExeTest, not the one just installed at $sysExeTest.*") {
    Write-Output 'PASS ps1 path: shadowing copy reported'
} else {
    Write-Output "FAIL ps1 path shadow: $out"; $failures++
}
$script:mockFound = [pscustomobject]@{ Source = $sysExeTest }
$script:printed = $false
$out = (Write-LatchetPathNote -IsUser $false -IsEphemeral $false -InstalledExe $sysExeTest -InstalledDir $sysDirTest -SystemDir $sysDirTest) -join ' '
if (-not $out) { Write-Output 'PASS ps1 path: silent when installed copy is first' } else { Write-Output "FAIL ps1 path silent: $out"; $failures++ }
$script:mockFound = [pscustomobject]@{ Source = $sysExeTest }
$script:printed = $false
$out = (Write-LatchetPathNote -IsUser $true -IsEphemeral $false -InstalledExe $userExeTest -InstalledDir $userDirTest -SystemDir $sysDirTest) -join ' '
if ($out -like "*A system-wide Latchet is also installed in $sysDirTest and was left as it is; typing latchet finds $sysExeTest first on PATH instead of $userExeTest.*") {
    Write-Output 'PASS ps1 path: user install notes system install found first'
} else {
    Write-Output "FAIL ps1 path user-sys-first: $out"; $failures++
}
$script:mockFound = [pscustomobject]@{ Source = $userExeTest }
$script:printed = $false
$out = (Write-LatchetPathNote -IsUser $true -IsEphemeral $false -InstalledExe $userExeTest -InstalledDir $userDirTest -SystemDir $sysDirTest) -join ' '
if ($out -like "*A system-wide Latchet is also installed in $sysDirTest and was left as it is; typing latchet finds $userExeTest first on PATH.*") {
    Write-Output 'PASS ps1 path: user install notes user copy found first'
} else {
    Write-Output "FAIL ps1 path user-self-first: $out"; $failures++
}
$script:mockFound = $null
$script:printed = $false
$out = (Write-LatchetPathNote -IsUser $true -IsEphemeral $false -InstalledExe $userExeTest -InstalledDir $userDirTest -SystemDir $sysDirTest) -join ' '
if ($out -like "*A system-wide Latchet is also installed in $sysDirTest*Run $userExeTest directly.*") {
    Write-Output 'PASS ps1 path: user install gives the full path when lookup fails'
} else {
    Write-Output "FAIL ps1 path user-none: $out"; $failures++
}
# Reinstall helpers: stale identity cleanup, server-removal detection, and dual-daemon warning.
$staleDir = Join-Path $root 'stale-state'
[void][IO.Directory]::CreateDirectory($staleDir)
foreach ($f in 'state.json', 'node.key', 'server-key-next.json', 'local-names.txt', 'cross-org-state.json', 'node-config.json') {
    Set-Content -LiteralPath (Join-Path $staleDir $f) -Value '{}'
}
$staleLog = Join-Path $root 'stale-daemon.log'
Set-Content -LiteralPath $staleLog -Value '{"code":"node_removed","message":"removed"}'
if ((Test-LatchetRemovedOnServer -LogPath $staleLog -StateDir $staleDir -FailedCode '') -and
    (Test-LatchetRemovedOnServer -LogPath '' -StateDir $staleDir -FailedCode 'node_expired') -and
    (-not (Test-LatchetRemovedOnServer -LogPath '' -StateDir $staleDir -FailedCode ''))) {
    Write-Output 'PASS ps1 reinstall: Test-LatchetRemovedOnServer detects log, failed_code, and live state'
} else {
    Write-Output 'FAIL ps1 reinstall: Test-LatchetRemovedOnServer mismatch'; $failures++
}
Set-Content -LiteralPath (Join-Path $staleDir 'networks.json') -Value '{}'
if ((-not (Test-LatchetRemovedOnServer -LogPath $staleLog -StateDir $staleDir -FailedCode '')) -and
    (-not (Test-LatchetRemovedOnServer -LogPath '' -StateDir $staleDir -FailedCode 'node_removed'))) {
    Write-Output 'PASS ps1 reinstall: a device in several networks is not signed in again'
} else {
    Write-Output 'FAIL ps1 reinstall: networks.json did not keep the identity'; $failures++
}
Remove-Item -LiteralPath (Join-Path $staleDir 'networks.json')
Clear-LatchetStaleIdentity -StateDir $staleDir
$leftStale = @('state.json', 'node.key', 'server-key-next.json', 'local-names.txt', 'cross-org-state.json' | Where-Object { Test-Path -LiteralPath (Join-Path $staleDir $_) })
if ($leftStale.Count -eq 0 -and (Test-Path -LiteralPath (Join-Path $staleDir 'node-config.json')) -and
    (Test-LatchetRemovedOnServer -LogPath '' -StateDir $staleDir -FailedCode '')) {
    Write-Output 'PASS ps1 reinstall: Clear-LatchetStaleIdentity removes identity files and keeps node-config.json'
} else {
    Write-Output "FAIL ps1 reinstall: leftover=$($leftStale -join ',')"; $failures++
}
$warnLocal = Join-Path $root 'warn-local'
$warnCaller = Join-Path $root 'warn-caller'
$warnProg = Join-Path $root 'warn-prog'
$warnSysState = Join-Path (Join-Path $warnProg 'Latchet') 'state'
$warnCallerDefault = Join-Path $warnCaller 'latchet'
$script:printed = $false
$out = (Write-LatchetOtherDaemonWarning -IsUser $false -IsEphemeral $false -InstalledExe $sysExeTest -SelectedStateDir $warnSysState -LocalAppData $warnLocal -CallerLocalAppData $warnCaller -ProgramDataDir $warnProg -Probe { param($d) $d -eq $warnCallerDefault }) -join ' '
if ($out -like "*Another Latchet daemon is running in $warnCallerDefault*" -and $out -like "*down --state-dir `"$warnCallerDefault`"*") {
    Write-Output 'PASS ps1 other-daemon: system install warns about caller default-dir daemon'
} else {
    Write-Output "FAIL ps1 other-daemon system: $out"; $failures++
}
$warnUserState = Join-Path (Join-Path $warnLocal 'Latchet') 'state'
$script:printed = $false
$out = (Write-LatchetOtherDaemonWarning -IsUser $true -IsEphemeral $false -InstalledExe $userExeTest -SelectedStateDir $warnUserState -LocalAppData $warnLocal -ProgramDataDir $warnProg -Probe { param($d) $d -eq $warnSysState }) -join ' '
if ($out -like "*Another Latchet daemon is running in $warnSysState*" -and $out -like '*administrator PowerShell*') {
    Write-Output 'PASS ps1 other-daemon: user install warns about running system daemon'
} else {
    Write-Output "FAIL ps1 other-daemon user: $out"; $failures++
}
$script:printed = $false
$out = (Write-LatchetOtherDaemonWarning -IsUser $false -IsEphemeral $true -InstalledExe $sysExeTest -SelectedStateDir $warnSysState -LocalAppData $warnLocal -CallerLocalAppData $warnCaller -ProgramDataDir $warnProg -Probe { param($d) $true }) -join ' '
if (-not $out) {
    Write-Output 'PASS ps1 other-daemon: ephemeral install stays silent'
} else {
    Write-Output "FAIL ps1 other-daemon ephemeral: $out"; $failures++
}
# One connected network of several is enough.
. ([scriptblock]::Create($text.Substring($text.IndexOf('function Wait-LatchetStatus'), $text.IndexOf('function Initialize-LatchetMachineDirectory') - $text.IndexOf('function Wait-LatchetStatus'))))
function Get-TestStatus { $global:LASTEXITCODE = 0; '{"control":{"state":"reconnecting"},"networks":[{"control":{"state":"registered"}}]}' }
$connected = $false
try { $connected = [bool](Wait-LatchetStatus 'Get-TestStatus' $root $null) } catch { }
if ($connected) { Write-Output 'PASS ps1 status: another network connected counts' } else { Write-Output 'FAIL ps1 status: only the first network is read'; $failures++ }
# A node that joined before is left running when it does not connect in time.
$loopStart = $text.IndexOf('        for ($attempt = 0; $attempt -lt 2; $attempt++) {')
$loopEnd = $text.IndexOf('        Write-LatchetResult $status', $loopStart)
$loop = [scriptblock]::Create($text.Substring($loopStart, $loopEnd - $loopStart))
foreach ($joined in $true, $false) {
    & {
        $script:killed = $false
        $registered = $joined
        $hadInitialJoinKey = $false; $Ephemeral = $false; $Key = ''; $nodeName = ''; $exe = 'x'; $daemonLog = Join-Path $root 'none.log'; $restartUser = $false
        function Start-Process {
            $p = [pscustomobject]@{ HasExited = $false }
            $p | Add-Member -MemberType ScriptMethod -Name Kill -Value { $script:killed = $true } -PassThru
        }
        function Wait-LatchetStatus { throw 'Timed out after 60s waiting to connect.' }
        function Test-LatchetRemovedOnServer { $false }
        function Get-LatchetDaemonError { }
        function Get-LatchetCommandText { 'latchet status' }
        try { & $loop | Out-Null } catch { }
        if ($script:killed -ne $joined) { Write-Output "PASS ps1 user start: joined=$joined" } else { Write-Output "FAIL ps1 user start: joined=$joined killed=$($script:killed)"; $script:failures++ }
    }
}
# A system upgrade: a launcher waiting between starts is ended with its task,
# and a failure after the stop starts the node again.
$upStart = $text.IndexOf('    $previous = Get-ScheduledTask -TaskName $taskName')
$upEnd = $text.IndexOf('    # PowerShell needs to search the folder and run the CLI', $upStart)
$lastStart = $text.LastIndexOf("} finally {")
$lastEnd = $text.IndexOf('# The checks above leave the exit code', $lastStart)
$upgrade = [scriptblock]::Create("try {`n" + $text.Substring($upStart, $upEnd - $upStart) + $text.Substring($lastStart, $lastEnd - $lastStart))
& {
    $taskName = 'Latchet'; $restartTask = $false; $restartUser = $false
    $machineState = ''; $state = $root; $oldProtocol = [Net.ServicePointManager]::SecurityProtocol; $oldJoin = $env:LATCHET_JOIN
    $download = Join-Path $root 'download-test'
    $task = @{ State = 'Running'; started = 0; tries = 0 }
    function Get-ScheduledTask {
        if (++$task.tries -gt 20) { throw 'the task never stopped' }
        [pscustomobject]@{ State = $task.State }
    }
    function Invoke-LatchetTaskCommand { @{ stopped = $true } }
    function Get-LatchetDaemonsOf { }
    function Stop-ScheduledTask { $task.State = 'Ready' }
    function Start-ScheduledTask { $task.started++ }
    function Start-Sleep { }
    function Install-LatchetProgram { throw 'disk full' }
    $failure = ''
    try { & $upgrade | Out-Null } catch { $failure = $_.Exception.Message }
    if ($failure -eq 'disk full' -and $task.started -eq 1) { Write-Output 'PASS ps1 upgrade: a waiting launcher is stopped and a failed upgrade starts the node again' } else { Write-Output "FAIL ps1 upgrade: '$failure' started $($task.started)"; $script:failures++ }
}
# A stored PATH keeps its %VARIABLE% entries and its registry kind.
$script:fakeKey = [pscustomobject]@{ value = '%SystemRoot%\system32;%JAVA_HOME%\bin'; written = $null; kind = $null }
$script:fakeKey | Add-Member -MemberType ScriptMethod -Name GetValue -Value { param($n, $d, $o) if ($o -eq 'DoNotExpandEnvironmentNames') { $this.value } else { 'expanded' } }
$script:fakeKey | Add-Member -MemberType ScriptMethod -Name GetValueKind -Value { 'ExpandString' }
$script:fakeKey | Add-Member -MemberType ScriptMethod -Name SetValue -Value { param($n, $v, $k) $this.written = $v; $this.value = $v; $this.kind = $k }
& {
    . ([scriptblock]::Create($text.Substring($pathStart, $pathEnd - $pathStart)))
    function Open-LatchetEnvironmentKey { $script:fakeKey }
    Update-LatchetPath 'C:\Latchet' Machine
    $added = "$($script:fakeKey.written)|$($script:fakeKey.kind)"
    Update-LatchetPath 'C:\Latchet' Machine -Remove
    if ($added -ceq '%SystemRoot%\system32;%JAVA_HOME%\bin;C:\Latchet|ExpandString' -and $script:fakeKey.written -ceq '%SystemRoot%\system32;%JAVA_HOME%\bin') {
        Write-Output 'PASS ps1 path: other entries are written back unexpanded'
    } else { Write-Output "FAIL ps1 path registry: $added then $($script:fakeKey.written)"; $script:failures++ }
}
# After an uninstall that kept the settings, no command of the removed program is printed.
$joinedStart = $text.IndexOf("if (`$registered) {`n    if (`$Key) {")
$joinedEnd = $text.IndexOf('# Whether the node serves the local proxy and runs TUN after this run')
$joinedBlock = [scriptblock]::Create("param(`$registered, `$Key, `$exe, `$state, `$stateFile)`n" + $text.Substring($joinedStart, $joinedEnd - $joinedStart))
$said = ''
try { & $joinedBlock $true 'k' (Join-Path $root 'gone/latchet.exe') $staleDir (Join-Path $staleDir 'state.json') } catch { $said = $_.Exception.Message }
if ($said -like '*Remove-Item*' -and $said -notlike '*latchet.exe*') { Write-Output 'PASS ps1 already a node: a step that works after an uninstall' } else { Write-Output "FAIL ps1 already a node: $said"; $failures++ }
Remove-Item -LiteralPath $root -Recurse -Force
if ($failures) { exit 1 }
Write-Output 'get.ps1 tests passed'
