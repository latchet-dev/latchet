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

$text = Get-Content -LiteralPath $script -Raw
$start = $text.IndexOf('# Whether the node serves the local proxy and runs TUN after this run')
$end = $text.IndexOf('# Saves what -Tun, -Router and -LocalProxy turn on')
if ($start -lt 0 -or $end -le $start) { throw 'get.ps1 no longer has the local proxy hint decision this test reads.' }
$block = $text.Substring($start, $end - $start)
$wrapper = [scriptblock]::Create(@"
param([switch]`$LocalProxy, [switch]`$Tun, [switch]`$Ephemeral, [switch]`$User, `$state)
$block
"`$proxyHint `$tunOn"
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
    if ($result -eq $expected) { Write-Output "PASS $label" } else { Write-Output "FAIL $label : $result"; $script:failures++ }
}
# The proxy hint follows the setting in force after this run, not the options alone.
Case 'no setting, no option' $null @{} 'False False'
Case 'this run turns the proxy on' $null @{ LocalProxy = $true } 'True False'
Case 'an earlier latchet set turned it on' '{"router":false,"local_proxy":"127.0.0.1:7378"}' @{} 'True False'
Case 'an ephemeral node reads no saved setting' '{"local_proxy":"127.0.0.1:7378","tun":true}' @{ Ephemeral = $true; User = $true } 'False False'
Case 'this run turns TUN on' $null @{ Tun = $true } 'False True'
Case 'an earlier latchet set turned TUN on' '{"tun":true}' @{} 'False True'
Case 'a user install never runs TUN' '{"tun":true}' @{ User = $true } 'False False'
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
$state = 'C:\Program Files\Latchet\state'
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
$status = [pscustomobject]@{ name = 'laptop'; ip = '100.64.0.7' }
Layout 'key install, system service' @(
    'Installed Latchet 0.1.0.', 'Connected as laptop (100.64.0.7).', '', 'The node starts at boot. To stop it:', '',
    '    & "C:\Program Files\Latchet\latchet.exe" down --state-dir "C:\Program Files\Latchet\state"') {
    Write-LatchetResult $status
    Write-LatchetParagraph 'The node starts at boot. To stop it:'
    Write-LatchetCommand ('& "{0}" down --state-dir "{1}"' -f $exe, $state)
}
$oldVersion = '0.1.0-rc.1'; $newVersion = '0.1.0-rc.2'
$networkName = 'staging'; $nodeName = 'desk'; $proxyHint = $true
Layout 'account login, name taken, local proxy' @(
    'Upgraded Latchet from 0.1.0-rc.1 to 0.1.0-rc.2.', 'Connected to staging as laptop (100.64.0.7).', 'The name desk was taken, so this node got laptop.', '',
    'Point this PowerShell at the local proxy:', '',
    '    & "C:\Program Files\Latchet\latchet.exe" local-proxy --env --state-dir "C:\Program Files\Latchet\state" | Invoke-Expression', '',
    'The node runs in the background. To stop it:', '',
    '    & "C:\Program Files\Latchet\latchet.exe" down --state-dir "C:\Program Files\Latchet\state"') {
    Write-LatchetResult $status
    Write-LatchetParagraph 'The node runs in the background. To stop it:'
    Write-LatchetCommand ('& "{0}" down --state-dir "{1}"' -f $exe, $state)
}
$proxyHint = $false; $tunOn = $true; $networkName = ''; $nodeName = ''; $oldVersion = ''; $newVersion = '0.1.0'
Layout 'TUN install' @(
    'Installed Latchet 0.1.0.', 'Connected as laptop (100.64.0.7).', '',
    'Reach other nodes by name, for example:', '',
    '    ping NAME', '',
    'Publish a port so others can reach it:', '',
    '    & "C:\Program Files\Latchet\latchet.exe" expose add PORT --state-dir "C:\Program Files\Latchet\state"', '',
    'The node starts at boot. To stop it:', '',
    '    & "C:\Program Files\Latchet\latchet.exe" down --state-dir "C:\Program Files\Latchet\state"') {
    Write-LatchetResult $status
    Write-LatchetParagraph 'The node starts at boot. To stop it:'
    Write-LatchetCommand ('& "{0}" down --state-dir "{1}"' -f $exe, $state)
}
$tunOn = $false
$oldVersion = '0.1.0'; $newVersion = '0.1.0'
$registered = $true; $networkName = ''; $proxyHint = $false
Layout 'upgrade says nothing about the name' @(
    'Latchet 0.1.0 is already installed.', 'Connected as laptop (100.64.0.7).', '',
    'The node starts at boot. To stop it:', '',
    '    & "C:\Program Files\Latchet\latchet.exe" down --state-dir "C:\Program Files\Latchet\state"') {
    Write-LatchetResult $status
    Write-LatchetParagraph 'The node starts at boot. To stop it:'
    Write-LatchetCommand ('& "{0}" down --state-dir "{1}"' -f $exe, $state)
}
Remove-Item -LiteralPath $root -Recurse -Force
if ($failures) { exit 1 }
Write-Output 'get.ps1 tests passed'
