# Install or upgrade Latchet on Windows with PowerShell 5.1 or later.
# Usage: & ([scriptblock]::Create((irm @LATCHET_DOWNLOAD_BASE@/windows))) -Key '...'
#        Supply the key through LATCHET_JOIN, for example from a CI secret.
#        Without a key the installer runs "latchet login": it prints a link and a code,
#        waits until you confirm this machine in the browser, then installs as usual.
#        A system install needs administrator rights; from a normal PowerShell the installer opens an
#        administrator window and Windows asks once.
#        Use -Version to select a version, -User to install without admin rights, -Ephemeral for a temporary node,
#        -Tun to reach other nodes by name from every program, -LocalProxy to serve the local HTTP and SOCKS5 proxy,
#        or -Router to enable routing.
#        -Network ID makes the confirmation page preselect that network.
#        -Tun, -Router and -LocalProxy turn on settings of the node, which stay until "latchet set" turns them off;
#        running the installer again only upgrades.
[CmdletBinding()]
param(
    [string]$Key = $env:LATCHET_JOIN,
    [ValidateScript({ $_ -cmatch '\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z' })]
    [string]$Name,
    [string]$Version = $env:LATCHET_VERSION,
    [switch]$User,
    [switch]$Ephemeral,
    [switch]$Router,
    [switch]$LocalProxy,
    [switch]$Tun,
    [switch]$NoTun,
    [string]$Kind,
    [ValidateScript({ $_ -cmatch '\A[A-Za-z0-9][A-Za-z0-9_-]{0,63}\z' })]
    [string]$Network
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
# Show a failure as the plain sentences it carries, as the shell installer
# does, not as a PowerShell error record. Exit only when run as a file: run
# from irm, exit would close the person's PowerShell window.
$runAsFile = [bool]$MyInvocation.MyCommand.Path
trap {
    if ($script:printed) { $Host.UI.WriteErrorLine('') }
    $Host.UI.WriteErrorLine($_.Exception.Message)
    $global:LASTEXITCODE = 1
    $global:LatchetFailed = $true
    if ($runAsFile) { exit 1 }
    return
}
$releaseSigners = '@LATCHET_ALLOWED_SIGNERS@'

# Started from a program that runs under PowerShell 7 ("latchet update"),
# Windows PowerShell inherits a module path that finds the modules of 7 first
# and cannot load them.
if ($PSVersionTable.PSEdition -eq 'Desktop') { $env:PSModulePath = "$PSHOME\Modules;$env:PSModulePath" }

if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw 'This installer needs Windows. On Linux or macOS use @LATCHET_DOWNLOAD_BASE@.'
}
if ($Version -and ($Version -notmatch '\A[A-Za-z0-9][A-Za-z0-9._-]*\z' -or $Version.Contains('..'))) {
    throw 'The version contains invalid characters.'
}
if ($Kind) {
    $Kind = $Kind.ToLowerInvariant()
    if ($Kind -cnotin @('computer', 'server')) {
        throw "Unknown -Kind '$Kind'. Use -Kind computer or -Kind server."
    }
}

# Query the host CPU so a shell running under emulation gets the native binary.
$architecture = Get-CimInstance -ClassName Win32_Processor | Select-Object -First 1 -ExpandProperty Architecture
$arch = switch ($architecture) {
    9 { 'amd64' }
    12 { 'arm64' }
    default { throw 'Latchet for Windows requires an x64 or ARM64 computer.' }
}
if ($Tun -and $NoTun) { throw 'Cannot combine -Tun and -NoTun. Drop one of them.' }
if ($Tun -and $Ephemeral) { throw 'An ephemeral node does not support -Tun. Drop -Ephemeral or -Tun.' }
if ($Tun -and $User) { throw 'TUN needs Administrator rights, so -Tun installs for the whole computer. Drop -User.' }
if ($Ephemeral) {
    if (-not $Key) { throw 'Set LATCHET_JOIN or pass -Key to join as a temporary node.' }
    $User = $true
}

$installRoot = if ($User) { [Environment]::GetFolderPath('LocalApplicationData') } else { [Environment]::GetFolderPath('ProgramFiles') }
$installDir = Join-Path $installRoot 'Latchet'
if ($Ephemeral) { $installDir = Join-Path $installDir 'temporary' }

# The registry key that holds a stored PATH.
function Open-LatchetEnvironmentKey {
    param([string]$Scope)
    if ($Scope -eq 'Machine') {
        return [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $true)
    }
    return [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
}

function Update-LatchetPath {
    param([string]$Directory, [string[]]$Scopes, [switch]$Remove)
    foreach ($scope in $Scopes) {
        # A stored PATH is read and written as it is in the registry: .NET would
        # replace every %VARIABLE% in it with today's value for good.
        $key = if ($scope -ne 'Process') { Open-LatchetEnvironmentKey $scope }
        $current = if ($key) { [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames') } else { $env:Path }
        $entries = $current -split ';'
        $others = @($entries | Where-Object { $_.TrimEnd('\') -ine $Directory })
        if ($Remove) {
            if ($others.Count -eq $entries.Count) { continue }
            $next = $others -join ';'
        } else {
            if ($others.Count -ne $entries.Count) { continue }
            $next = if ($current) { "$current;$Directory" } else { $Directory }
        }
        if (-not $key) { $env:Path = $next; continue }
        $kind = if ($null -ne $key.GetValue('Path')) { $key.GetValueKind('Path') } else { 'ExpandString' }
        $key.SetValue('Path', $next, $kind)
        # Removing a variable that is not there changes nothing, but tells open
        # programs that the environment changed.
        [Environment]::SetEnvironmentVariable('LATCHET_PATH_CHANGED', $null, 'User')
    }
}

# True for the text of one local, domain or Microsoft Entra account SID and
# nothing else: not a group such as Everyone or Users, and no other text. The
# daemon checks the record the same way before it grants the account access.
function Test-LatchetAccountSid {
    param([string]$Sid)
    if ($Sid -cnotmatch '\AS-1-(5-21|12-1)(-(0|[1-9][0-9]{0,9})){4}\z') { return $false }
    $parts = $Sid.Split('-')
    foreach ($part in $parts[4..7]) {
        if ([uint64]$part -gt [uint32]::MaxValue) { return $false }
    }
    # Relative IDs below 1000, but for the built-in Administrator, are groups
    # and service accounts.
    if ($parts[2] -eq '5' -and [uint64]$parts[7] -ne 500 -and [uint64]$parts[7] -lt 1000) { return $false }
    return $true
}

# Starts the administrator copy of the installer. This is the one place that
# shows the Windows permission prompt.
function Start-LatchetElevated {
    param([string]$FilePath, [string[]]$ArgumentList)
    Start-Process -FilePath $FilePath -ArgumentList $ArgumentList -Verb RunAs -Wait -PassThru
}

# A value as a single-quoted PowerShell literal. The language's own escaping
# also covers the curly quotes, which PowerShell reads as quotes too.
function ConvertTo-LatchetLiteral {
    param([string]$Value)
    "'" + [Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent($Value) + "'"
}

# The whole text of this installer, for the administrator copy. It is read
# from the root of the syntax tree of a function defined here, so it is the
# same under a saved file, `& ([scriptblock]::Create(...))` and `irm ... | iex`.
# The root is accepted only when it is this installer itself: a script block
# with a param block that defines the function as a top-level statement. Inside
# a wrapper such as `iex "& { $(irm ...) } -Key x; other"` the root is the
# caller's text, which must not be run as administrator.
function Get-LatchetSelfText {
    $command = Get-Command Invoke-LatchetElevated -CommandType Function -ErrorAction SilentlyContinue
    $wrapped = 'This installer cannot run inside another script block. Run & ([scriptblock]::Create((irm @LATCHET_DOWNLOAD_BASE@/windows))) with the same options.'
    if (-not $command -or -not $command.ScriptBlock) { throw $wrapped }
    $function = $command.ScriptBlock.Ast
    $node = $function
    while ($node.Parent) { $node = $node.Parent }
    $top = $false
    if ($node -is [Management.Automation.Language.ScriptBlockAst] -and $node.ParamBlock -and $node.EndBlock) {
        foreach ($statement in $node.EndBlock.Statements) {
            if ($statement -is [Management.Automation.Language.FunctionDefinitionAst] -and $statement.Name -eq 'Invoke-LatchetElevated') { $top = $true }
        }
    }
    if (-not $top) { throw $wrapped }
    $node.Extent.Text
}

# Runs this installer again in a window with administrator rights and returns
# its exit code. The administrator copy is this very text, not a new download:
# a second download could be a different release or come from another server,
# and the text already holds the release verification keys and the download
# address this run was given. The copy checks the downloaded release exactly as
# this run would.
function Invoke-LatchetElevated {
    param([string]$ScriptText, [hashtable]$Bound, [string]$JoinKey)
    if (-not $ScriptText) { throw 'The installer could not read its own text to start an administrator copy. Save it to a file and run that file, or use -User.' }
    # A private folder with a random name; only this user and administrators
    # can read it. The window that Windows starts gets its environment from the
    # registry, not from this process, so the key travels in a file here and
    # the loop guard in the command itself.
    $folder = Join-Path ([IO.Path]::GetTempPath()) ('latchet-' + [Guid]::NewGuid().ToString('N'))
    try {
        [void][IO.Directory]::CreateDirectory($folder)
        $acl = New-Object Security.AccessControl.DirectorySecurity
        $acl.SetAccessRuleProtection($true, $false)
        $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
        $sids = @([Security.Principal.WindowsIdentity]::GetCurrent().User, [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
        foreach ($sid in $sids) {
            $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', $inherit, 'None', 'Allow')))
        }
        Set-Acl -LiteralPath $folder -AclObject $acl
        $file = Join-Path $folder 'install.ps1'
        $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes($ScriptText)
        [IO.File]::WriteAllBytes($file, $bytes)
        $keyFile = Join-Path $folder 'key'
        if ($JoinKey) { [IO.File]::WriteAllText($keyFile, $JoinKey, (New-Object Text.UTF8Encoding($false))) }
        $hash = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($bytes)).Replace('-', '')
        # The original options, as a splat table. -Key is not among them.
        $pairs = foreach ($name in $Bound.Keys) {
            if ($name -eq 'Key') { continue }
            $value = $Bound[$name]
            if ($value -is [Management.Automation.SwitchParameter]) { if ($value.IsPresent) { "'$name'=`$true" } }
            else { "'$name'=" + (ConvertTo-LatchetLiteral ([string]$value)) }
        }
        $table = '@{' + (@($pairs) -join ';') + '}'
        # The window does not get this session's environment either. These are
        # the settings the installer reads from it besides the key.
        $settings = foreach ($name in 'LATCHET_VERSION', 'LATCHET_DOWNLOAD_BASE', 'LATCHET_LOGIN_SERVER', 'LATCHET_UPDATE_PID', 'LATCHET_VERIFIED_LIST') {
            $value = [Environment]::GetEnvironmentVariable($name)
            if ($value) { '    $env:' + $name + ' = ' + (ConvertTo-LatchetLiteral $value) }
        }
        $settingLines = @($settings) -join "`n"
        $callerLocalAppData = [Environment]::GetFolderPath('LocalApplicationData')
        $callerLocalAppDataLine = if ($callerLocalAppData) { '    $global:LatchetCallerLocalAppData = ' + (ConvertTo-LatchetLiteral $callerLocalAppData) } else { '' }
        # UAC may run the window as another account, so the window learns from
        # here which account started the installer.
        $callerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $callerSidLine = if (Test-LatchetAccountSid $callerSid) { '    $global:LatchetCallerSid = ' + (ConvertTo-LatchetLiteral $callerSid) } else { '' }
        $fileLiteral = ConvertTo-LatchetLiteral $file
        $keyLiteral = ConvertTo-LatchetLiteral $keyFile
        # The window checks the file against the hash it was started with, then
        # runs the text it just checked, so a change to the file in between does
        # not run. It reads the key file and deletes it at once, and hands the
        # key to the installer as a parameter, not on any command line. It stays
        # open until Enter so the result can be read.
        $command = @"
`$ErrorActionPreference = 'Stop'
`$exit = 1
try {
    `$bytes = [IO.File]::ReadAllBytes($fileLiteral)
    if ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash(`$bytes)).Replace('-', '') -ne '$hash') {
        throw 'The installer file changed before it could run. Nothing was installed.'
    }
    `$global:LatchetFailed = `$false
    `$global:LatchetElevated = `$true
$callerLocalAppDataLine
$callerSidLine
$settingLines
    `$options = $table
    if (Test-Path -LiteralPath $keyLiteral) {
        `$options['Key'] = [IO.File]::ReadAllText($keyLiteral)
        Remove-Item -LiteralPath $keyLiteral -Force
    }
    & ([scriptblock]::Create([Text.Encoding]::UTF8.GetString(`$bytes))) @options
    `$exit = if (`$global:LatchetFailed) { 1 } else { 0 }
} catch { [Console]::Error.WriteLine(`$_.Exception.Message) }
Read-Host 'Press Enter to close this window' | Out-Null
exit `$exit
"@
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
        # Only a PowerShell console host can take -EncodedCommand and report its
        # exit code; ISE and other hosts run Windows PowerShell instead.
        $shell = (Get-Process -Id $PID).Path
        if ((Split-Path -Leaf $shell) -notin @('powershell.exe', 'pwsh.exe')) {
            $shell = Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe'
        }
        try {
            $process = Start-LatchetElevated -FilePath $shell -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $encoded)
        } catch {
            # Windows PowerShell gives no error code for a refusal, only a
            # translated sentence, so a refusal and a block look the same here.
            throw 'Administrator approval was declined or blocked, so nothing was installed. To install without a network adapter, run the installer with -User -LocalProxy.'
        }
        return [int]$process.ExitCode
    } finally {
        Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if (-not $User) {
    $principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        if ($global:LatchetElevated) { throw 'The window did not get administrator rights. Run the installer with -User, or sign in as an administrator.' }
        $selfText = Get-LatchetSelfText
        Write-Output 'Latchet needs administrator rights. Windows will ask once; choose Yes.'
        # UAC can use a different account, so only the caller can update its user PATH.
        $userDir = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Latchet'
        $userExe = Join-Path $userDir 'latchet.exe'
        $hadUserCopy = Test-Path -LiteralPath $userExe -PathType Leaf
        $code = Invoke-LatchetElevated -ScriptText $selfText -Bound $PSBoundParameters -JoinKey $Key
        if ($code -eq 0) {
            if ($hadUserCopy -and -not (Test-Path -LiteralPath $userExe)) {
                Update-LatchetPath $userDir User,Process -Remove
            }
            Update-LatchetPath $installDir Process
            Write-Output 'The installer finished in the administrator window.'
        } else {
            $Host.UI.WriteErrorLine(('The installer failed in the administrator window (exit code {0}). Its messages were shown there.' -f $code))
            $global:LatchetFailed = $true
        }
        $global:LASTEXITCODE = $code
        if ($runAsFile) { exit $code }
        return
    }
}

# A system install keeps the program in Program Files and its state in
# ProgramData. Releases before 0.2.7 kept both in Program Files and look for the
# state there; this run moves it when it installs a later one.
$state = Join-Path $installDir 'state'
$machineState = ''
$stateNeedsName = $false
if (-not $User) {
    $machineState = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'Latchet\state'
    $looksInProgramFiles = $Version -match '\Av?0\.(1\.|2\.[0-6](\D|\z))'
    if (Test-Path -LiteralPath $machineState) { $state = $machineState; $stateNeedsName = $looksInProgramFiles }
    elseif ($looksInProgramFiles) { $machineState = '' }
    elseif (-not (Test-Path -LiteralPath $state)) { $state = $machineState }
}
$exe = Join-Path $installDir 'latchet.exe'
$stateFile = Join-Path $state 'state.json'
# networks.json: the node left its first network and is in others.
$registered = (Test-Path -LiteralPath $stateFile -PathType Leaf) -or
    (Test-Path -LiteralPath (Join-Path $state 'networks.json') -PathType Leaf)
$hadInitialJoinKey = [bool]$Key
$networkName = ''
$oldVersion = ''
$newVersion = ''
if ($registered) {
    if ($Key) {
        $logout = '& "{0}" logout --state-dir "{1}"' -f $exe, $state
        $login = '& "{0}" login --join -' -f $exe
        $rejoin = 'To rejoin with a new key, run this first:'
        # In several networks a plain logout is refused.
        if (Test-Path -LiteralPath (Join-Path $state 'networks.json') -PathType Leaf) {
            $logout += ' --all'
            $rejoin = 'To leave every network and rejoin with a new key, run this first:'
        }
        $next = "$rejoin`n`n    $logout`n`nTo join another network and stay in this one, run:`n`n    $login"
        # An uninstall that kept the settings also removed the program the
        # commands above would run.
        if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) {
            $next = "Its settings are left from an earlier install. To bring that node back, run the installer again without a key.`n`nTo delete them and join with the new key, run this, then the installer again:`n`n    Remove-Item -Recurse -Force `"$state`""
        }
        # The state directory belongs to the service account; the name is a
        # courtesy, so a file this shell cannot read still gives the next step.
        $identity = $null
        try { $identity = Get-Content -LiteralPath $stateFile -Raw -ErrorAction Stop | ConvertFrom-Json } catch { }
        if ($identity) {
            throw "This machine is already the node $($identity.name).`n`n$next"
        }
        throw "This machine is already a node.`n`n$next"
    }
}
# Whether the node serves the local proxy and runs TUN after this run, for the
# hint at the end and for wintun.dll: this run turns it on, or an earlier
# latchet set did. Fresh system installs default to TUN.
$proxyHint = [bool]$LocalProxy
$setTun = [bool]$Tun
if (-not $registered -and -not (Test-Path -LiteralPath $exe) -and -not (Test-Path -LiteralPath (Join-Path $state 'node-config.json')) -and -not $Ephemeral -and -not $User -and -not $Tun -and -not $NoTun -and -not $LocalProxy) {
    $setTun = $true
}
$tunOn = $setTun
if (-not $Ephemeral) {
    try {
        $saved = Get-Content -LiteralPath (Join-Path $state 'node-config.json') -Raw -ErrorAction Stop | ConvertFrom-Json
        $proxyHint = $proxyHint -or [bool]$saved.local_proxy
        $tunOn = $tunOn -or [bool]$saved.tun
    } catch { }
}
# A node installed with -User cannot run TUN.
if ($User) { $tunOn = $false; $setTun = $false }
# A registered node keeps its name; assigning to the validated -Name parameter
# would re-run its validation and reject the empty value.
$nodeName = if ($registered) { '' } else { $Name }

# Saves what -Tun, -Router and -LocalProxy turn on with latchet set, while the
# node is stopped; the node reads it at every start. An ephemeral node saves nothing.
function Set-LatchetSettings {
    param([switch]$DeferProxy)
    if ($Ephemeral) { return }
    $settings = @()
    if ($Router) { $settings += 'router' }
    if ($LocalProxy -and -not $DeferProxy) { $settings += 'local-proxy' }
    if ($setTun) { $settings += 'tun' }
    foreach ($setting in $settings) {
        $ErrorActionPreference = 'Continue'
        $output = & $exe set $setting on --state-dir $state 2>&1 | Out-String
        $setExit = $LASTEXITCODE
        $ErrorActionPreference = 'Stop'
        if ($setExit -ne 0) { throw ("Latchet could not turn on {0}:{1}{2}" -f $setting, [Environment]::NewLine, $output.Trim()) }
    }
}

# TUN mode on Windows needs wintun.dll, the adapter driver of the WireGuard
# project, next to latchet.exe. Its license allows passing it on with programs
# that use it through its published interface; it is fetched from its own site
# and accepted only with this exact checksum and a valid signature of
# WireGuard LLC.
$wintunUri = 'https://www.wintun.net/builds/wintun-0.14.1.zip'
$wintunSha256 = '07C256185D6EE3652E09FA55C0B673E2624B565E02C4B9091C79CA7D2F24EF51'

# Checks the downloaded Wintun archive and writes the DLL for this computer's
# architecture to the destination file.
function Expand-LatchetWintun {
    param([string]$Zip, [string]$Architecture, [string]$Destination)
    if ((Get-FileHash -LiteralPath $Zip -Algorithm SHA256).Hash -ne $wintunSha256) {
        throw 'The Wintun download did not match its SHA-256 checksum. Run the installer again.'
    }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $package = [IO.Compression.ZipFile]::OpenRead($Zip)
    try {
        $entry = $package.GetEntry("wintun/bin/$Architecture/wintun.dll")
        if (-not $entry) { throw "The Wintun download has no wintun.dll for $Architecture." }
        [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $Destination, $true)
    } finally {
        $package.Dispose()
    }
    if (Get-Command Get-AuthenticodeSignature -ErrorAction SilentlyContinue) {
        $signature = Get-AuthenticodeSignature -LiteralPath $Destination
        if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '(^|, )O=WireGuard LLC(,|$)') {
            Remove-Item -LiteralPath $Destination -Force
            throw 'wintun.dll is not signed by WireGuard LLC. Run the installer again.'
        }
    }
}

# Runs ssh-keygen with its output discarded and returns the exit code.
function Invoke-LatchetSshKeygen {
    param([string]$Path, [string[]]$Arguments, [string]$InputFile)
    $quoted = foreach ($argument in $Arguments) { '"' + $argument + '"' }
    $sink = [IO.Path]::GetTempFileName()
    $empty = [IO.Path]::GetTempFileName()
    try {
        $parameters = @{
            FilePath = $Path; ArgumentList = @($quoted); NoNewWindow = $true; Wait = $true; PassThru = $true
            RedirectStandardOutput = $sink; RedirectStandardError = "$sink.err"
        }
        $parameters['RedirectStandardInput'] = if ($InputFile) { $InputFile } else { $empty }
        (Start-Process @parameters).ExitCode
    } finally {
        Remove-Item -LiteralPath $sink, "$sink.err", $empty -ErrorAction SilentlyContinue
    }
}

# Checks SHA256SUMS against its signature: 'verified', 'mismatch', or
# 'unsupported' when this ssh-keygen cannot read the release keys. OpenSSH
# older than 8.2 (Windows 10 ships 8.1) does not know ED25519-SK keys.
# Whether it can is decided only from the keys this installer carries and the
# local tool, never from the downloaded signature, which an attacker controls:
# a forged one could otherwise name an unknown key type and ask for the check
# to be skipped.
function Get-LatchetSignatureResult {
    param([string]$SshKeygen, [string]$Signers, [string]$Sums, [string]$Signature, [string]$Folder)
    $lines = @($Signers -split '~' | Where-Object { $_ })
    $keyFile = Join-Path $Folder 'release_key.pub'
    foreach ($line in $lines) {
        $fields = $line -split ' '
        # Each line ends with the key type and the key; no comment follows.
        [IO.File]::WriteAllText($keyFile, ($fields[-2] + ' ' + $fields[-1] + "`n"), (New-Object Text.UTF8Encoding($false)))
        if ((Invoke-LatchetSshKeygen -Path $SshKeygen -Arguments @('-l', '-f', $keyFile)) -ne 0) { return 'unsupported' }
    }
    $signersFile = Join-Path $Folder 'allowed_signers'
    [IO.File]::WriteAllText($signersFile, ($lines -join "`n") + "`n", (New-Object Text.UTF8Encoding($false)))
    $identity = ($lines[0] -split ' ')[0]
    $exit = Invoke-LatchetSshKeygen -Path $SshKeygen -Arguments @('-Y', 'verify', '-f', $signersFile, '-I', $identity, '-n', 'latchet-release', '-s', $Signature) -InputFile $Sums
    if ($exit -eq 0) { 'verified' } else { 'mismatch' }
}

# The message and hint of the error the daemon printed last, or $null.
function Get-LatchetDaemonError {
    param([string]$LogPath)
    if (-not (Test-Path -LiteralPath $LogPath -PathType Leaf)) { return $null }
    $found = $null
    foreach ($line in (Get-Content -LiteralPath $LogPath -Tail 40)) {
        try { $entry = $line | ConvertFrom-Json } catch { continue }
        if ($entry.code -and $entry.message) { $found = (@($entry.message, $entry.hint) | Where-Object { $_ }) -join [Environment]::NewLine }
    }
    return $found
}

# Every message is a paragraph, with a blank line between it and the one before.
# A command or a link goes on a line of its own, indented four spaces, with
# blank lines around it and nothing after it, so copying the line copies only it.
$script:printed = $false
function Write-LatchetGap {
    if ($script:printed) { Write-Output '' }
    $script:printed = $true
}
function Write-LatchetParagraph {
    param([string[]]$Lines)
    Write-LatchetGap
    foreach ($line in $Lines) { Write-Output $line }
}
function Write-LatchetCommand {
    param([string]$Command)
    Write-Output ''
    Write-Output ('    ' + $Command)
}

# The command to show a person: "latchet ..." when that runs this install, and
# the full path and state folder when PATH finds another copy, or none, or when
# a second install on this machine could answer instead.
function Get-LatchetCommandText {
    param([string]$Arguments)
    $otherRoot = [Environment]::GetFolderPath($(if ($User) { 'ProgramFiles' } else { 'LocalApplicationData' }))
    $other = $otherRoot -and (Test-Path -LiteralPath (Join-Path $otherRoot 'Latchet\latchet.exe') -PathType Leaf)
    $found = (Get-Command latchet -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Source
    # The administrator window closes after the install; the window the person
    # returns to has the new PATH, although this one does not.
    $onPath = if ($found) { $found -ieq $exe } else { [bool]$global:LatchetElevated }
    # Releases before 0.2.7 do not look for the state in ProgramData.
    if ($onPath -and -not $other -and -not $stateNeedsName) { return "latchet $Arguments" }
    return '& "{0}" {1} --state-dir "{2}"' -f $exe, $Arguments, $state
}

function Get-LatchetProxyNote {
    $ErrorActionPreference = 'Continue'
    $proxyNote = (& $exe local-proxy --state-dir $state --summary 2>$null | Out-String).Trim()
    $ErrorActionPreference = 'Stop'
    return $proxyNote
}

function Write-LatchetProxyHint {
    param($Access)
    if ($Access.reason) {
        Write-LatchetParagraph ("TUN is off. " + $Access.reason)
    }
    if ($proxyHint -or $Access.mode -eq 'local-proxy') {
        $proxyNote = Get-LatchetProxyNote
        if ($proxyNote) {
            Write-LatchetParagraph $proxyNote
        } else {
            Write-LatchetParagraph 'Check browser proxy status and addresses:'
            Write-LatchetCommand (Get-LatchetCommandText 'local-proxy')
        }
    }
    if ($Access.mode -eq 'tun') {
        Write-LatchetParagraph 'Reach other nodes by name, for example:'
        Write-LatchetCommand 'ping NAME'
        Write-LatchetParagraph 'Publish a port so others can reach it:'
        Write-LatchetCommand (Get-LatchetCommandText 'expose add PORT')
    }
}

# The connected message, the name note when the network gave another name than
# the one asked for, the modes kept or dropped, and the proxy hint.
function Write-LatchetResult {
    param($Status)
    if (-not $newVersion) {
        Write-LatchetGap
    } elseif (-not $oldVersion) {
        Write-LatchetParagraph "Installed Latchet $newVersion."
    } elseif ($oldVersion -eq $newVersion) {
        Write-LatchetParagraph "Latchet $newVersion is already installed."
    } else {
        Write-LatchetParagraph "Upgraded Latchet from $oldVersion to $newVersion."
    }
    if ($networkName) {
        Write-Output ('Connected to {0} as {1}.' -f $networkName, $Status.name)
    } else {
        Write-Output ('Connected as {0}.' -f $Status.name)
    }
    if (-not $registered -and $nodeName -and $nodeName -ne $Status.name) {
        Write-Output ('The name {0} was taken, so this node got {1}.' -f $nodeName, $Status.name)
    }
    Write-LatchetProxyHint $Status.access
}

# Puts the new program in place. Windows does not let a running program be
# overwritten, and "latchet update" runs from the very file it replaces, but it
# lets one be renamed. The old file goes away now or at the next update.
function Install-LatchetProgram {
    param([string]$Source, [string]$Destination)
    $old = "$Destination.old"
    Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $Destination -PathType Leaf) { Move-Item -LiteralPath $Destination -Destination $old -Force }
    try {
        Copy-Item -LiteralPath $Source -Destination $Destination -Force
    } catch {
        if (Test-Path -LiteralPath $old) { Move-Item -LiteralPath $old -Destination $Destination -Force }
        throw
    }
    Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue
}

# One copy of the function serves the installer and the launcher it writes
# (daemon.ps1 runs alone, so it cannot reach anything defined here).
$stopFunctionSource = @'
# Ends the daemons that hold a state directory. An older release speaks another
# version of the local protocol, so this release's `down` cannot ask it to stop.
function Stop-LatchetDaemonsOf {
    param([string]$State)
    $found = @(Get-LatchetDaemonsOf $State)
    foreach ($daemon in $found) { Stop-Process -Id $daemon.ProcessId -Force -ErrorAction SilentlyContinue }
    $found | ForEach-Object { Wait-Process -Id $_.ProcessId -Timeout 30 -ErrorAction SilentlyContinue }
    $found.Count
}
function Get-LatchetDaemonsOf {
    param([string]$State)
    # The directory must be the whole value of --state-dir: a sibling that only
    # starts with the same text (.latchet and .latchet2) is another node.
    $dir = [regex]::Escape($State.TrimEnd('\', '/'))
    $given = '--state-dir(\s+|=)"?' + $dir + '[\\/]?"?(\s|$)'
    Get-CimInstance -ClassName Win32_Process -Filter "Name = 'latchet.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -and $_.CommandLine -match $given -and $_.CommandLine -match '\sup(\s|$)' }
}
'@
. ([scriptblock]::Create($stopFunctionSource))

function Wait-LatchetStatus {
    param([string]$Executable, [string]$State, [Diagnostics.Process]$Daemon)
    # Windows PowerShell may wrap a native program's redirected stderr in error records.
    $ErrorActionPreference = 'Continue'
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        $result = & $Executable status --state-dir $State --json 2>$null
        if ($LASTEXITCODE -eq 0) {
            $status = $result | ConvertFrom-Json
            # networks: only there when the device is in several, and one of them
            # connecting is enough.
            $states = @($status) + @($status.networks | Where-Object { $_ }) | ForEach-Object { $_.control.state }
            if ($states -contains 'registered') { return $status }
            if ($status.control.state -eq 'failed' -and $status.control.code -in @('node_removed', 'node_expired')) {
                throw ("failed:{0}" -f $status.control.code)
            }
        }
        # A daemon that already exited will not connect; its log says why.
        if ($Daemon -and $Daemon.HasExited) { throw 'The node stopped before it connected.' }
        Start-Sleep -Milliseconds 250
    } while ($timer.Elapsed.TotalSeconds -lt 58)
    throw 'Timed out after 60s waiting to connect. Check the join key and network, then retry.'
}

function Initialize-LatchetMachineDirectory {
    param([string]$Path)
    [void][IO.Directory]::CreateDirectory($Path)
    if ((Get-Item -LiteralPath $Path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'The Latchet installation folder points to another location. Choose a regular folder before reinstalling.'
    }
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($sid), 'FullControl',
            'ContainerInherit, ObjectInherit', 'None', 'Allow'
        )
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}

# Creates the ProgramData folder that holds the state. Any account may create
# folders there, so it is made with its permissions in one step, and one that is
# already there is used only when an administrator made it that way: another
# account could have prepared it, contents included.
function Initialize-LatchetDataDirectory {
    param([string]$Path)
    $administrators = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner($administrators)
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in $system, $administrators) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
    }
    if (-not (Test-Path -LiteralPath $Path)) {
        if ($PSVersionTable.PSVersion.Major -eq 5) {
            [void][IO.Directory]::CreateDirectory($Path, $acl)
        } else {
            [IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($Path), $acl)
        }
    }
    $current = Get-Acl -LiteralPath $Path
    $owner = $current.GetOwner([Security.Principal.SecurityIdentifier])
    if (((Get-Item -LiteralPath $Path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        ($owner -ne $administrators -and $owner -ne $system) -or -not $current.AreAccessRulesProtected) {
        throw "The folder $Path was not created by the Latchet installer, so nothing was put in it. Rename or delete it, then run the installer again."
    }
}

function Move-LatchetState {
    param([string]$From, [string]$To)
    if ([IO.Path]::GetPathRoot($From) -ne [IO.Path]::GetPathRoot($To)) {
        # Another drive needs a copy, which gets its final name once complete.
        Remove-Item -LiteralPath "$To.new" -Recurse -Force -ErrorAction SilentlyContinue
        Copy-Item -LiteralPath $From -Destination "$To.new" -Recurse
        [IO.Directory]::Move("$To.new", $To)
        Remove-Item -LiteralPath $From -Recurse -Force
        return
    }
    [IO.Directory]::Move($From, $To)
}

function Invoke-LatchetTaskCommand {
    param($TaskPrincipal, [string]$PowerShellExe, [string]$Launcher, [string]$Operation, [string]$ResultPath)
    $name = 'Latchet-' + [Guid]::NewGuid().ToString('N')
    $arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -Operation {1} -ResultPath "{2}"' -f $Launcher, $Operation, $ResultPath
    $action = New-ScheduledTaskAction -Execute $PowerShellExe -Argument $arguments
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $name -Action $action -Principal $TaskPrincipal -Settings $settings | Out-Null
    try {
        $timer = [Diagnostics.Stopwatch]::StartNew()
        Start-ScheduledTask -TaskName $name
        do {
            if (Test-Path -LiteralPath $ResultPath -PathType Leaf) {
                return (Get-Content -LiteralPath $ResultPath -Raw | ConvertFrom-Json)
            }
            Start-Sleep -Milliseconds 250
        } while ($timer.Elapsed.TotalSeconds -lt 60)
        throw 'The Latchet task did not respond within 60 seconds. Check Task Scheduler and run the installer again.'
    } finally {
        Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $name -Confirm:$false
        Remove-Item -LiteralPath $ResultPath, "$ResultPath.tmp" -ErrorAction SilentlyContinue
    }
}

# A system install replaces an earlier per-user install made by this script:
# left in place, its background node would keep a second node running and its
# command could hide the new one on PATH. Only a regular latchet.exe in the
# caller's LocalApplicationData\Latchet folder is removed; the state folder stays.
# Never execute the user-writable binary from an administrator process.
function Test-LatchetSafePath {
    param([string]$Path)
    if (-not $Path -or $Path -match '[\r\n]' -or $Path -match '^[\\/]{2}') { return $false }
    if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
        if ($Path -notmatch '^[A-Za-z]:[\\/]') { return $false }
    } else {
        if (-not $Path.StartsWith('/')) { return $false }
    }
    try {
        $full = [IO.Path]::GetFullPath($Path).TrimEnd('\', '/')
        $rootPath = [IO.Path]::GetPathRoot($Path).TrimEnd('\', '/')
        if (-not $full -or $full -ieq $rootPath) { return $false }
    } catch {
        return $false
    }
    return $true
}

function Test-LatchetNotReparsePoint {
    param([string]$Path)
    try {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        return -not [bool]($item.Attributes -band [IO.FileAttributes]::ReparsePoint)
    } catch {
        return $false
    }
}

function Test-LatchetPeFile {
    param([string]$Path)
    try {
        $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        try {
            if ($stream.Length -lt 64) { return $false }
            $dos = New-Object byte[] 64
            if ($stream.Read($dos, 0, 64) -ne 64) { return $false }
            if ($dos[0] -ne 0x4D -or $dos[1] -ne 0x5A) { return $false }
            $peOffset = [BitConverter]::ToInt32($dos, 60)
            if ($peOffset -lt 64 -or ($peOffset + 4) -gt $stream.Length) { return $false }
            [void]$stream.Seek($peOffset, [IO.SeekOrigin]::Begin)
            $sig = New-Object byte[] 4
            if ($stream.Read($sig, 0, 4) -ne 4) { return $false }
            return ($sig[0] -eq 0x50 -and $sig[1] -eq 0x45 -and $sig[2] -eq 0 -and $sig[3] -eq 0)
        } finally {
            $stream.Dispose()
        }
    } catch {
        return $false
    }
}

function Test-LatchetUserBinary {
    param(
        [string]$Path,
        [string]$StateDir,
        [string]$LogPath
    )
    if (-not (Test-LatchetPeFile $Path)) { return $false }
    try {
        if (Get-Command Get-AuthenticodeSignature -ErrorAction SilentlyContinue) {
            $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction SilentlyContinue
            if ($sig -and $sig.Status -eq 'Valid' -and $sig.SignerCertificate -and
                $sig.SignerCertificate.Subject -match '(^|, )(O|CN)=Latchet\b') {
                return $true
            }
        }
    } catch { }
    try {
        $vi = [Diagnostics.FileVersionInfo]::GetVersionInfo($Path)
        if ($vi -and (
            ($vi.ProductName -and $vi.ProductName -match '\bLatchet\b') -or
            ($vi.InternalName -and $vi.InternalName -ieq 'latchet') -or
            ($vi.OriginalFilename -and $vi.OriginalFilename -ieq 'latchet.exe')
        )) {
            return $true
        }
    } catch { }
    try {
        $hasState = (Test-Path -LiteralPath $StateDir -PathType Container) -and
            (Test-LatchetNotReparsePoint $StateDir) -and (
                ((Test-Path -LiteralPath (Join-Path $StateDir 'state.json') -PathType Leaf) -and (Test-LatchetNotReparsePoint (Join-Path $StateDir 'state.json'))) -or
                ((Test-Path -LiteralPath (Join-Path $StateDir 'node-config.json') -PathType Leaf) -and (Test-LatchetNotReparsePoint (Join-Path $StateDir 'node-config.json')))
            )
        $hasLog = (Test-Path -LiteralPath $LogPath -PathType Leaf) -and (Test-LatchetNotReparsePoint $LogPath)
        return ($hasState -or $hasLog)
    } catch {
        return $false
    }
}

function Remove-LatchetUserInstall {
    param(
        [string]$LocalAppData = $(if ($global:LatchetCallerLocalAppData) { $global:LatchetCallerLocalAppData } else { [Environment]::GetFolderPath('LocalApplicationData') }),
        [string]$SystemExe = $exe,
        [string]$SystemDir = $installDir
    )
    if (-not (Test-LatchetSafePath $LocalAppData)) { return }
    try {
        if (-not (Test-Path -LiteralPath $LocalAppData -PathType Container)) { return }
        if (-not (Test-LatchetNotReparsePoint $LocalAppData)) { return }
        $prevDir = Join-Path $LocalAppData 'Latchet'
        if (-not (Test-Path -LiteralPath $prevDir -PathType Container)) { return }
        $prevExe = Join-Path $prevDir 'latchet.exe'
        $prevState = Join-Path $prevDir 'state'
        $prevLog = Join-Path $prevDir 'daemon.log'
        if (-not (Test-Path -LiteralPath $prevExe)) { return }
        if ([IO.Path]::GetFullPath($prevExe) -ieq [IO.Path]::GetFullPath($SystemExe)) { return }
        $dirNotReparse = Test-LatchetNotReparsePoint $prevDir
        $exeItem = Get-Item -LiteralPath $prevExe -Force -ErrorAction Stop
        $exeRegular = (-not $exeItem.PSIsContainer) -and (-not [bool]($exeItem.Attributes -band [IO.FileAttributes]::ReparsePoint))
        $binOurs = $false
        if ($dirNotReparse -and $exeRegular) {
            $binOurs = Test-LatchetUserBinary -Path $prevExe -StateDir $prevState -LogPath $prevLog
        }
    } catch {
        Write-LatchetParagraph "Could not inspect $prevExe ($($_.Exception.Message)), so it was left alone. If typing latchet runs it instead of $SystemExe, remove it or put $SystemDir first on PATH."
        return
    }
    if (-not $binOurs) {
        Write-LatchetParagraph "$prevExe was not installed by this script, so it was left alone. If typing latchet runs it instead of $SystemExe, remove it or put $SystemDir first on PATH."
        return
    }
    $proxyBackup = Join-Path $prevState 'system-proxy.json'
    if (Test-Path -LiteralPath $proxyBackup) {
        # Only the verified system binary may run elevated. The user daemon
        # restores the proxy in its own session before answering down.
        $ErrorActionPreference = 'Continue'
        & $SystemExe down --state-dir $prevState --json 2>&1 | Out-Null
        $ErrorActionPreference = 'Stop'
        if ($LASTEXITCODE -ne 0 -or (Test-Path -LiteralPath $proxyBackup)) {
            Write-LatchetParagraph "The user proxy could not be restored. Run latchet down --state-dir `"$prevState`" as the original user before removing $prevExe."
            return
        }
    }
    try {
        $running = @(Get-Process -Name latchet -ErrorAction SilentlyContinue | Where-Object { $_.Path -ieq $prevExe })
        foreach ($proc in $running) { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue }
        if ($running) { $running | Wait-Process -Timeout 30 -ErrorAction SilentlyContinue }
    } catch { }
    try { [void](Stop-LatchetDaemonsOf $prevState) } catch { }
    try {
        if (-not (Test-LatchetNotReparsePoint $LocalAppData) -or
            -not (Test-LatchetNotReparsePoint $prevDir) -or
            -not (Test-LatchetNotReparsePoint $prevExe)) {
            Write-LatchetParagraph "$prevExe was not installed by this script, so it was left alone. If typing latchet runs it instead of $SystemExe, remove it or put $SystemDir first on PATH."
            return
        }
        Remove-Item -LiteralPath $prevExe -Force -ErrorAction Stop
    } catch {
        Write-LatchetParagraph "Could not remove the earlier per-user copy at $prevExe ($($_.Exception.Message)). Stop it and remove it yourself, or put $SystemDir first on PATH."
        return
    }
    if (-not $global:LatchetElevated) { Update-LatchetPath $prevDir User,Process -Remove }
    if (Test-Path -LiteralPath $prevState -PathType Container) {
        Write-LatchetParagraph "Removed the earlier per-user install of Latchet ($prevExe), so this machine runs one node. Its settings are still in $prevState."
    } else {
        Write-LatchetParagraph "Removed the earlier per-user install of Latchet ($prevExe), so this machine runs one node."
    }
}

# Says so when typing latchet would not run the copy just installed, and, for
# a per-user install, that a system-wide one is also there.
function Write-LatchetPathNote {
    param(
        [bool]$IsUser = [bool]$User,
        [bool]$IsEphemeral = [bool]$Ephemeral,
        [string]$InstalledExe = $exe,
        [string]$InstalledDir = $installDir,
        [string]$SystemDir = (Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Latchet')
    )
    if ($IsEphemeral) { return }
    $foundCmd = Get-Command latchet -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    $found = if ($foundCmd) { $foundCmd.Source } else { '' }
    $same = $false
    if ($found) {
        $same = [IO.Path]::GetFullPath($found) -ieq [IO.Path]::GetFullPath($InstalledExe)
    }
    $systemCopy = $false
    if ($IsUser) {
        $sysExe = Join-Path $SystemDir 'latchet.exe'
        $sysTask = $null
        if (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) {
            $sysTask = Get-ScheduledTask -TaskName 'Latchet' -TaskPath '\' -ErrorAction SilentlyContinue
        }
        if ((Test-Path -LiteralPath $sysExe -PathType Leaf) -or $sysTask) { $systemCopy = $true }
    }
    if ($systemCopy) {
        $sysWhere = if (Test-Path -LiteralPath (Join-Path $SystemDir 'latchet.exe') -PathType Leaf) {
            "A system-wide Latchet is also installed in $SystemDir"
        } else {
            'A system-wide Latchet is also installed'
        }
        if ($same) {
            Write-LatchetParagraph "$sysWhere and was left as it is; typing latchet finds $InstalledExe first on PATH. To keep only the system install, run the installer again without -User."
        } elseif ($found) {
            Write-LatchetParagraph "$sysWhere and was left as it is; typing latchet finds $found first on PATH instead of $InstalledExe. Use $InstalledExe directly, put $InstalledDir first on PATH, or run the installer again without -User to keep only the system install."
        } else {
            Write-LatchetParagraph "$sysWhere and was left as it is. PowerShell could not find latchet. Run $InstalledExe directly. To keep only the system install, run the installer again without -User."
        }
    } elseif ($found -and -not $same) {
        Write-LatchetParagraph "Typing latchet runs $found, not the one just installed at $InstalledExe. Remove $found, or put $InstalledDir first on PATH and open a new terminal."
    }
}

# Clears leftover node identity files when the server removed or expired this
# node and the installer is signing in again to rejoin.
function Clear-LatchetStaleIdentity {
    param([string]$StateDir)
    # Without the note the daemon leaves, the settings would be taken for those
    # of whatever network comes next.
    $former = Join-Path $StateDir 'former-network.json'
    if (-not (Test-Path -LiteralPath $former)) {
        Set-Content -LiteralPath $former -Value '{}' -Encoding ascii -ErrorAction SilentlyContinue
    }
    foreach ($name in 'state.json', 'node.key', 'server-key-next.json', 'local-names.txt', 'cross-org-state.json') {
        Remove-Item -LiteralPath (Join-Path $StateDir $name) -Force -ErrorAction SilentlyContinue
    }
}

# True when the daemon reported node_removed/node_expired or already cleared
# state.json after removal, so a rerun without a join key can sign in again.
function Test-LatchetRemovedOnServer {
    param(
        [string]$LogPath,
        [string]$StateDir,
        [string]$FailedCode = ''
    )
    # In several networks the daemon handles a removal itself: what says
    # node_removed may be another network than the first.
    if ($StateDir -and (Test-Path -LiteralPath (Join-Path $StateDir 'networks.json') -PathType Leaf)) { return $false }
    if ($FailedCode -in @('node_removed', 'node_expired')) { return $true }
    if ($LogPath -and (Test-Path -LiteralPath $LogPath -PathType Leaf)) {
        foreach ($line in (Get-Content -LiteralPath $LogPath -Tail 40 -ErrorAction SilentlyContinue)) {
            try { $entry = $line | ConvertFrom-Json } catch { continue }
            if ($entry.code -in @('node_removed', 'node_expired')) { return $true }
        }
    }
    if ($StateDir -and -not (Test-Path -LiteralPath (Join-Path $StateDir 'state.json') -PathType Leaf)) {
        return $true
    }
    return $false
}

# Warns when another standard state directory on this machine has a running
# Latchet daemon (for example a manual foreground daemon alongside the
# installed system or per-user node).
function Write-LatchetOtherDaemonWarning {
    param(
        [bool]$IsUser = [bool]$User,
        [bool]$IsEphemeral = [bool]$Ephemeral,
        [string]$InstalledExe = $exe,
        [string]$SelectedStateDir = $state,
        [string]$LocalAppData = [Environment]::GetFolderPath('LocalApplicationData'),
        [string]$CallerLocalAppData = $(if ($global:LatchetCallerLocalAppData) { $global:LatchetCallerLocalAppData } else { '' }),
        [string]$ProgramDataDir = [Environment]::GetFolderPath('CommonApplicationData'),
        [scriptblock]$Probe = $null
    )
    if ($IsEphemeral) { return }
    $candidates = @()
    if ($IsUser) {
        if ($LocalAppData) { $candidates += @{ Dir = (Join-Path $LocalAppData 'latchet'); Admin = $false } }
        if ($ProgramDataDir) { $candidates += @{ Dir = (Join-Path (Join-Path $ProgramDataDir 'Latchet') 'state'); Admin = $true } }
    } else {
        if ($CallerLocalAppData) { $candidates += @{ Dir = (Join-Path $CallerLocalAppData 'latchet'); Admin = $false } }
        if ($LocalAppData) { $candidates += @{ Dir = (Join-Path $LocalAppData 'latchet'); Admin = $false } }
    }
    $seen = @{}
    $selectedFull = try { [IO.Path]::GetFullPath($SelectedStateDir).TrimEnd('\', '/').ToLowerInvariant() } catch { $SelectedStateDir.ToLowerInvariant() }
    foreach ($item in $candidates) {
        $dir = $item.Dir
        if (-not $dir) { continue }
        $full = try { [IO.Path]::GetFullPath($dir).TrimEnd('\', '/').ToLowerInvariant() } catch { $dir.ToLowerInvariant() }
        if ($full -eq $selectedFull -or $seen.ContainsKey($full)) { continue }
        $seen[$full] = $true
        $running = $false
        if ($Probe) {
            $running = [bool](& $Probe $dir)
        } else {
            $ErrorActionPreference = 'Continue'
            & $InstalledExe status --state-dir $dir --json 2>$null | Out-Null
            $running = ($LASTEXITCODE -eq 0)
            $ErrorActionPreference = 'Stop'
        }
        if ($running) {
            if ($item.Admin) {
                Write-LatchetParagraph "Another Latchet daemon is running in $dir. Stop it from an administrator PowerShell so this machine runs one node:"
            } else {
                Write-LatchetParagraph "Another Latchet daemon is running in $dir. Stop it so this machine runs one node:"
            }
            Write-LatchetCommand ('& "{0}" down --state-dir "{1}"' -f $InstalledExe, $dir)
        }
    }
}

# Runs interactive browser sign-in via `latchet login --env-file` and returns
# the granted join key, node name, and network name.
function Invoke-LatchetDeviceLogin {
    param(
        [string]$LoginExe,
        [string]$DownloadDir,
        [string]$Context = 'install'
    )
    # The release build fills in the sign-in site that goes with the download
    # site; an address the caller already chose wins.
    $defaultLogin = '@LATCHET_LOGIN_SERVER@'
    if (-not $env:LATCHET_LOGIN_SERVER -and $defaultLogin -and $defaultLogin -ne ('@' + 'LATCHET_LOGIN_SERVER@')) {
        $env:LATCHET_LOGIN_SERVER = $defaultLogin
    }
    # A task an earlier install left behind has no identity to run; it must not
    # run while the person signs in, or after the sign-in fails.
    if (-not $User) { Stop-ScheduledTask -TaskName 'Latchet' -TaskPath '\' -ErrorAction SilentlyContinue }
    $loginFile = Join-Path $DownloadDir 'login.env'
    Remove-Item -LiteralPath $loginFile -Force -ErrorAction SilentlyContinue
    $loginArguments = @('login', '--state-dir', $state, '--env-file', $loginFile)
    if ($Name) { $loginArguments += @('--name', $Name) }
    if ($Kind) { $loginArguments += @('--kind', $Kind) }
    if ($Network) { $loginArguments += @('--network', $Network) }
    $ErrorActionPreference = 'Continue'
    # The sign-in prints its own paragraph: the link, the code, the wait.
    Write-LatchetGap
    & $LoginExe @loginArguments
    $loginExit = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    if ($loginExit -ne 0) {
        if ($Context -eq 'rejoin') {
            throw 'Sign-in did not finish. Run the installer again to retry.'
        }
        throw 'Sign-in did not finish, so nothing was installed. Run the installer again to retry.'
    }
    $grantedKey = ''
    $grantedName = ''
    $grantedNetwork = ''
    foreach ($line in Get-Content -LiteralPath $loginFile) {
        if ($line -cmatch '\ALATCHET_JOIN=(latchet1[._][A-Za-z0-9._-]+)\z') { $grantedKey = $Matches[1] }
        if ($line -cmatch '\ALATCHET_NAME=([a-z0-9][a-z0-9-]*)\z') { $grantedName = $Matches[1] }
        if ($line -cmatch '\ALATCHET_NETWORK=(.+)\z') { $grantedNetwork = $Matches[1] }
    }
    Remove-Item -LiteralPath $loginFile -Force -ErrorAction SilentlyContinue
    if (-not $grantedKey -or -not $grantedName) { throw 'The sign-in did not return a usable key. Run the installer again.' }
    return @{ Key = $grantedKey; Name = $grantedName; Network = $grantedNetwork }
}

$launcherSource = @'
param([string]$Operation = 'Start', [string]$ResultPath)
$ErrorActionPreference = 'Stop'
$exe = Join-Path $PSScriptRoot 'latchet.exe'
$state = '#STATE#'
$joinFile = Join-Path $PSScriptRoot 'join.env'
$logFile = Join-Path $PSScriptRoot 'daemon.log'
$firstStartFile = Join-Path $PSScriptRoot 'first-start'
# The log stays open for appending, with every line flushed, so the installer
# can read it while the node runs.
function Open-LatchetLog {
    param([string]$Path)
    $stream = New-Object IO.FileStream($Path, [IO.FileMode]::Append, [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite)
    $writer = New-Object IO.StreamWriter($stream, (New-Object Text.UTF8Encoding($false)))
    $writer.AutoFlush = $true
    $writer
}
# Keeps daemon.log under 1 MiB: closes the log, moves the full file to
# daemon.log.1 and opens a new one. Returns the writer to use from then on.
function Limit-LatchetLog {
    param([string]$Path, $Writer)
    $item = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if ($item -and $item.Length -gt 1MB) {
        if ($Writer) { $Writer.Dispose() }
        Move-Item -LiteralPath $Path -Destination "$Path.1" -Force
        return (Open-LatchetLog $Path)
    }
    $Writer
}
# How long to wait before the next start: twice the last wait while the node
# keeps failing fast, at most 60 seconds, and back to 2 once it ran for a minute.
function Get-LatchetRestartDelay {
    param([int]$Previous, [double]$RanSeconds)
    if ($RanSeconds -ge 60) { return 2 }
    [Math]::Min($Previous * 2, 60)
}
#STOP_FUNCTION#
Remove-Item Env:LATCHET_JOIN -ErrorAction SilentlyContinue
switch ($Operation) {
    'Start' {
        # A node that ran for a while and then failed (a crash ends the process)
        # is started again, as systemd and launchd do on the other systems: Task
        # Scheduler's own restart setting only covers a task that could not be
        # launched. The wait starts at 2 seconds and doubles while it keeps
        # failing fast, up to 60 seconds. 0 is a stop, 78 a failure that starting
        # again cannot fix. The installer leaves the first-start file before it
        # starts the task; with it, a failure within ten seconds is reported, not
        # retried. A start at boot has no such file and retries, because the
        # network may not be up yet.
        $delay = 2
        $first = Test-Path -LiteralPath $firstStartFile -PathType Leaf
        Remove-Item -LiteralPath $firstStartFile -ErrorAction SilentlyContinue
        while ($true) {
            $ErrorActionPreference = 'Stop'
            # --json puts errors on stdout. Both streams are appended to
            # daemon.log, which the installer reads when the node exits at once.
            $arguments = @('--json', 'up', '--state-dir', $state)
            # networks.json: the node left its first network and is in others.
            if (-not (Test-Path -LiteralPath (Join-Path $state 'state.json')) -and
                -not (Test-Path -LiteralPath (Join-Path $state 'networks.json'))) {
                if (-not (Test-Path -LiteralPath $joinFile -PathType Leaf)) { exit 0 }
                $join = Get-Content -LiteralPath $joinFile -Raw | ConvertFrom-Json
                $env:LATCHET_JOIN = $join.key
                if ($join.name) { $arguments += @('--name', $join.name) }
            }
            $ErrorActionPreference = 'Continue'
            $writer = Limit-LatchetLog $logFile $null
            if (-not $writer) { $writer = Open-LatchetLog $logFile }
            $ran = [Diagnostics.Stopwatch]::StartNew()
            $lines = 0
            & $exe @arguments 2>&1 | ForEach-Object {
                $writer.WriteLine([string]$_)
                if (++$lines % 100 -eq 0) { $writer = Limit-LatchetLog $logFile $writer }
            }
            $code = $LASTEXITCODE
            $writer.Dispose()
            Remove-Item Env:LATCHET_JOIN -ErrorAction SilentlyContinue
            if ($code -eq 0 -or $code -eq 78 -or ($first -and $ran.Elapsed.TotalSeconds -lt 10)) { exit $code }
            $first = $false
            Start-Sleep -Seconds $delay
            $delay = Get-LatchetRestartDelay -Previous $delay -RanSeconds $ran.Elapsed.TotalSeconds
        }
    }
    'Stop' {
        $ErrorActionPreference = 'Continue'
        $downOutput = & $exe down --state-dir $state --json 2>&1 | Out-String
        $stopped = ($LASTEXITCODE -eq 0)
        if (-not $stopped -and $downOutput -match 'version_unsupported') {
            # A node of an older release cannot be asked to stop by this release's command.
            # The task goes first, or its launcher starts the node again.
            Stop-ScheduledTask -TaskName 'Latchet' -TaskPath '\' -ErrorAction SilentlyContinue
            $stopped = ((Stop-LatchetDaemonsOf $state) -gt 0)
        }
        $ErrorActionPreference = 'Stop'
        $result = @{ stopped = $stopped } | ConvertTo-Json -Compress
    }
    'Proxy' {
        & $exe set local-proxy on --state-dir $state --json | Out-Null
        $result = @{ enabled = ($LASTEXITCODE -eq 0) } | ConvertTo-Json -Compress
    }
    'Status' {
        if (-not (Test-Path -LiteralPath (Join-Path $state 'state.json')) -and
            -not (Test-Path -LiteralPath (Join-Path $state 'networks.json')) -and
            -not (Test-Path -LiteralPath $joinFile)) {
            $result = '{"configured":false}'
            break
        }
        $ErrorActionPreference = 'Continue'
        $timer = [Diagnostics.Stopwatch]::StartNew()
        $result = '{"configured":true,"connected":false}'
        do {
            $json = & $exe status --state-dir $state --json 2>$null
            if ($LASTEXITCODE -eq 0) {
                $status = $json | ConvertFrom-Json
                # networks: only there when the device is in several.
                $states = @($status) + @($status.networks | Where-Object { $_ }) | ForEach-Object { $_.control.state }
                if ($states -contains 'registered') {
                    $result = @{ configured = $true; connected = $true; name = $status.name; access = $status.access } | ConvertTo-Json -Compress
                    break
                }
                if ($status.control.state -eq 'failed' -and $status.control.code -in @('node_removed', 'node_expired')) {
                    $result = @{ configured = $true; connected = $false; failed_code = $status.control.code } | ConvertTo-Json -Compress
                    break
                }
            }
            # The task stops when the node exits; it will not connect after that.
            $task = Get-ScheduledTask -TaskName 'Latchet' -TaskPath '\' -ErrorAction SilentlyContinue
            if ($timer.Elapsed.TotalSeconds -gt 3 -and $task -and $task.State -ne 'Running') { break }
            Start-Sleep -Milliseconds 250
        } while ($timer.Elapsed.TotalSeconds -lt 56)
        $ErrorActionPreference = 'Stop'
    }
}
[IO.File]::WriteAllText("$ResultPath.tmp", $result)
[IO.File]::Move("$ResultPath.tmp", $ResultPath)
'@.Replace('#STOP_FUNCTION#', $stopFunctionSource)

# The release build fills in the site this copy was published on.
$defaultBase = '@LATCHET_DOWNLOAD_BASE@'
$base = if ($env:LATCHET_DOWNLOAD_BASE) { $env:LATCHET_DOWNLOAD_BASE.TrimEnd('/') } elseif ($defaultBase -ne ('@' + 'LATCHET_DOWNLOAD_BASE@')) { $defaultBase } else {
    throw 'This installer has no download address. Download it from the release site, or set LATCHET_DOWNLOAD_BASE.'
}
$uri = [Uri]$base
if (-not $uri.IsAbsoluteUri -or $uri.Scheme -notin 'http', 'https' -or $uri.Query -or $uri.Fragment) {
    throw 'Set LATCHET_DOWNLOAD_BASE to an HTTP or HTTPS URL without a query or fragment.'
}
$downloadBase = if ($Version) { "$base/$Version" } else { $base }
$archive = "latchet-windows-$arch.zip"
$downloadRoot = if ($User) { [IO.Path]::GetTempPath() } else { [Environment]::GetFolderPath('ProgramFiles') }
$download = Join-Path $downloadRoot ('latchet-' + [Guid]::NewGuid().ToString('N'))
$oldJoin = $env:LATCHET_JOIN
# Windows PowerShell draws a progress bar per received block, which makes a
# download many times slower; this scope only.
$ProgressPreference = 'SilentlyContinue'
# Set while a node that was running is stopped by this run: a failure must not
# leave it that way.
$restartTask = $false
$restartUser = $false
$oldProtocol = [Net.ServicePointManager]::SecurityProtocol
Remove-Item Env:LATCHET_JOIN -ErrorAction SilentlyContinue
try {
    # Every account can read what is created below Program Files, and the
    # sign-in leaves its join key here for a moment.
    if ($User) { [void][IO.Directory]::CreateDirectory($download) } else { Initialize-LatchetMachineDirectory $download }
    if ($PSVersionTable.PSVersion.Major -eq 5) {
        [Net.ServicePointManager]::SecurityProtocol = $oldProtocol -bor [Net.SecurityProtocolType]::Tls12
    }
    $sums = Join-Path $download 'SHA256SUMS'
    $zip = Join-Path $download $archive
    Write-LatchetParagraph 'Downloading Latchet...'
    Invoke-WebRequest -Uri "$downloadBase/SHA256SUMS" -OutFile $sums -UseBasicParsing
    # ssh-keygen 8.2 or newer can check the release signature; older ones do
    # not know `-Y verify` and answer with an option error.
    # The copy that runs as administrator takes only the one Windows ships; a
    # user's PATH is searched only for a per-user install, which runs with that
    # user's own rights.
    # A 32-bit PowerShell on 64-bit Windows sees System32 redirected to
    # SysWOW64, which has no OpenSSH; Sysnative reaches the real folder.
    $systemFolder = if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { 'Sysnative' } else { 'System32' }
    $sshKeygen = Join-Path $env:SystemRoot "$systemFolder\OpenSSH\ssh-keygen.exe"
    if (-not (Test-Path -LiteralPath $sshKeygen -PathType Leaf)) {
        $found = if ($User) { Get-Command ssh-keygen -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1 } else { $null }
        $sshKeygen = if ($found) { $found.Source } else { $null }
    }
    $canVerify = $false
    if ($env:LATCHET_VERIFIED_LIST) {
        # latchet update checked the signature of the list with this checksum.
        if ((Get-FileHash -LiteralPath $sums -Algorithm SHA256).Hash -ne $env:LATCHET_VERIFIED_LIST) {
            throw 'The release changed during the update. Run latchet update again.'
        }
    } elseif ($sshKeygen) {
        $nullFile = Join-Path $download 'empty'
        [IO.File]::WriteAllBytes($nullFile, [byte[]]@())
        $probeErr = Join-Path $download 'probe.err'
        $probe = Start-Process -FilePath $sshKeygen -ArgumentList @('-Y', 'verify', '-f', ('"' + $nullFile + '"'), '-I', 'probe', '-n', 'probe', '-s', ('"' + $nullFile + '"')) `
            -RedirectStandardInput $nullFile -RedirectStandardOutput (Join-Path $download 'probe.out') -RedirectStandardError $probeErr -NoNewWindow -Wait -PassThru
        $canVerify = -not ((Get-Content -Raw -LiteralPath $probeErr) -match 'unknown option|invalid option|illegal option')
    }
    if ($canVerify) {
        if ($releaseSigners.StartsWith('@')) { throw 'The installer has no release verification keys. Use a signed release with a configured installer.' }
        $signature = Join-Path $download 'SHA256SUMS.sig'
        Invoke-WebRequest -Uri "$downloadBase/SHA256SUMS.sig" -OutFile $signature -UseBasicParsing
        switch (Get-LatchetSignatureResult -SshKeygen $sshKeygen -Signers $releaseSigners -Sums $sums -Signature $signature -Folder $download) {
            'mismatch' { throw 'The release signature did not verify. Download the installer again from the Latchet download site.' }
            'unsupported' { $canVerify = $false }
        }
    }
    if (-not $canVerify -and -not $env:LATCHET_VERIFIED_LIST) {
        Write-LatchetParagraph 'Verified SHA-256 only. Install ssh-keygen (OpenSSH 8.2 or newer) to verify the release signature.'
    }
    $pattern = '\A([0-9a-fA-F]{64}) [ *]' + [Regex]::Escape($archive) + '\z'
    $matchesForArchive = @(Select-String -LiteralPath $sums -Pattern $pattern)
    if ($matchesForArchive.Count -eq 0) {
        $releaseLabel = if ($Version) { "version $Version" } else { 'the current release' }
        throw "Latchet has no Windows $arch download ($archive) in $releaseLabel. Try a newer release, omit -Version, or build latchet-cli from source with Cargo."
    }
    if ($matchesForArchive.Count -gt 1) {
        throw "The checksum list has multiple entries for $archive. Download the installer again from the Latchet download site."
    }
    $expected = $matchesForArchive[0].Matches[0].Groups[1].Value
    Invoke-WebRequest -Uri "$downloadBase/$archive" -OutFile $zip -UseBasicParsing
    if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $expected) {
        throw 'The Windows download did not match its SHA-256 checksum. Download it again before installing.'
    }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $verifiedExe = Join-Path $download 'latchet.exe'
    $package = [IO.Compression.ZipFile]::OpenRead($zip)
    try {
        $entry = $package.GetEntry('latchet.exe')
        if (-not $entry) { throw 'The Windows archive is missing latchet.exe. Download the matching Windows release.' }
        [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $verifiedExe)
    } finally {
        $package.Dispose()
    }
    # A binary that cannot start would otherwise surface only as a task that
    # never connects; say what is wrong before anything is installed.
    $probe = Start-Process -FilePath $verifiedExe -ArgumentList '--version' -Wait -PassThru -WindowStyle Hidden
    if ($probe.ExitCode -ne 0) {
        throw ('latchet.exe could not start on this computer (exit code 0x{0:x8}). Install the latest Windows updates, then run the installer again.' -f $probe.ExitCode)
    }

    $verifiedWintun = Join-Path $download 'wintun.dll'
    if ($tunOn) {
        $wintunZip = Join-Path $download 'wintun.zip'
        Invoke-WebRequest -Uri $wintunUri -OutFile $wintunZip -UseBasicParsing
        Expand-LatchetWintun -Zip $wintunZip -Architecture $arch -Destination $verifiedWintun
    }

    # The versions, for the result: the one installed now and the one this replaces.
    $versionPattern = '\A\S+ (\S+)'
    $newOutput = "$(& $verifiedExe --version 2>$null)"
    if ($newOutput -match $versionPattern) { $newVersion = $Matches[1] }
    if (Test-Path -LiteralPath $exe -PathType Leaf) {
        $oldOutput = "$(& $exe --version 2>$null)"
        if ($oldOutput -match $versionPattern) { $oldVersion = $Matches[1] }
    }

    if (-not $Key -and -not $registered) {
        # Sign in as the person running the installer, before anything is installed.
        # The key goes to a file in the private download folder, never to the output.
        $login = Invoke-LatchetDeviceLogin -LoginExe $verifiedExe -DownloadDir $download -Context 'install'
        $Key = $login.Key
        $nodeName = $login.Name
        $networkName = $login.Network
    }

    if ($User) {
        [void][IO.Directory]::CreateDirectory($installDir)
        $running = @(Get-Process -Name latchet -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $exe -and "$($_.Id)" -ne $env:LATCHET_UPDATE_PID })
        if ($running) {
            $restartUser = [bool]$registered
            $downOutput = & $exe down --state-dir $state --json 2>&1 | Out-String
            if ($LASTEXITCODE -ne 0) {
                # A node of an older release, whose binary was already replaced, cannot be asked to stop.
                if ($downOutput -notmatch 'version_unsupported' -or (Stop-LatchetDaemonsOf $state) -eq 0) {
                    throw 'Latchet could not stop. Stop it before running the installer again.'
                }
            }
            $running | Wait-Process -Timeout 30 -ErrorAction SilentlyContinue
        }
        Install-LatchetProgram -Source $verifiedExe -Destination $exe
        if (-not $Ephemeral) { Update-LatchetPath $installDir User,Process }
        Set-LatchetSettings
        Write-LatchetParagraph 'Starting Latchet...'
        $daemonLog = Join-Path $installDir 'daemon.log'
        $status = $null
        for ($attempt = 0; $attempt -lt 2; $attempt++) {
            $arguments = @('--json', 'up', '--state-dir', ('"{0}"' -f $state))
            if ($nodeName) { $arguments += @('--name', $nodeName) }
            if ($Ephemeral) {
                # An ephemeral node saves nothing, so it takes its settings as options.
                $arguments += '--ephemeral'
                if ($Router) { $arguments += '--router' }
                if ($LocalProxy) { $arguments += '--local-proxy' }
            }
            $env:LATCHET_JOIN = $Key
            try {
                $daemon = Start-Process -FilePath $exe -ArgumentList $arguments -WindowStyle Hidden -PassThru -RedirectStandardOutput $daemonLog
                $restartUser = $false
            } finally {
                Remove-Item Env:LATCHET_JOIN -ErrorAction SilentlyContinue
            }
            try {
                $status = Wait-LatchetStatus $exe $state $daemon
                break
            } catch {
                $waitError = $_
                $failedCode = if ($waitError.Exception.Message -match '\Afailed:(node_removed|node_expired)\z') { $Matches[1] } else { '' }
                $rejoin = $attempt -eq 0 -and $registered -and -not $hadInitialJoinKey -and -not $Ephemeral -and (Test-LatchetRemovedOnServer -LogPath $daemonLog -StateDir $state -FailedCode $failedCode)
                # A node that joined before keeps trying: a server that is slow or
                # down for a while must not leave it off, as nothing starts it again.
                if ($registered -and -not $rejoin -and -not $daemon.HasExited) {
                    throw "Latchet is installed and running, but has not connected yet. It keeps trying. To check on it, run: $(Get-LatchetCommandText 'status')"
                }
                if (-not $daemon.HasExited) { $daemon.Kill() }
                if ($rejoin) {
                    Write-LatchetParagraph 'This node was removed on the server. Signing in to rejoin...'
                    Clear-LatchetStaleIdentity -StateDir $state
                    # Once more: what was set before is for the network that removed the node.
                    Set-LatchetSettings
                    $registered = $false
                    $login = Invoke-LatchetDeviceLogin -LoginExe $exe -DownloadDir $download -Context 'rejoin'
                    $Key = $login.Key
                    $nodeName = $login.Name
                    $networkName = $login.Network
                    continue
                }
                $reported = Get-LatchetDaemonError $daemonLog
                if (-not $reported) { throw $waitError }
                # Nothing starts this node again by itself.
                if ($registered) { $reported += "`r`n`r`nLatchet is installed, but the node is not running. Run the installer again to start it." }
                throw $reported
            }
        }
        Write-LatchetResult $status
        Write-LatchetPathNote
        Write-LatchetOtherDaemonWarning
        Write-LatchetParagraph 'The node runs in the background. To stop it:'
        Write-LatchetCommand (Get-LatchetCommandText 'down')
        $global:LASTEXITCODE = 0
        return
    }

    Initialize-LatchetMachineDirectory $installDir
    # Before the running node is stopped, so a refusal leaves it running.
    if ($machineState) { Initialize-LatchetDataDirectory (Split-Path -Parent $machineState) }
    $taskName = 'Latchet'
    $launcher = Join-Path $installDir 'daemon.ps1'
    $joinFile = Join-Path $installDir 'join.env'
    $resultPath = Join-Path $installDir ('task-' + [Guid]::NewGuid().ToString('N') + '.json')
    $powerShellExe = Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe'
    $taskPrincipal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
    $previous = Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue
    if ($previous.State -eq 'Running') {
        $restartTask = $true
        $result = Invoke-LatchetTaskCommand -TaskPrincipal $taskPrincipal -PowerShellExe $powerShellExe -Launcher $launcher -Operation Stop -ResultPath $resultPath
        if (-not $result.stopped) { throw 'Latchet could not stop. Check the Latchet task in Task Scheduler, then try the upgrade again.' }
        $timer = [Diagnostics.Stopwatch]::StartNew()
        while ((Get-ScheduledTask -TaskName $taskName -TaskPath '\').State -eq 'Running') {
            if ($timer.Elapsed.TotalSeconds -ge 30) { throw 'Latchet did not stop. Try the upgrade again after the task stops.' }
            # A launcher waiting between two starts of a failing node has no
            # daemon to ask; it ends only with its task.
            if (-not @(Get-LatchetDaemonsOf $state).Count) { Stop-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue }
            Start-Sleep -Milliseconds 250
        }
    }
    if ($machineState -and $state -ne $machineState) {
        try {
            Move-LatchetState $state $machineState
        } catch {
            if ($previous) { Start-ScheduledTask -TaskName $taskName -TaskPath '\' }
            throw "The saved state of this node could not be moved to ${machineState}: $($_.Exception.Message) Run the installer again."
        }
        $state = $machineState
        $stateFile = Join-Path $state 'state.json'
        # If this run ends early, the task still finds the node at the next start.
        [IO.File]::WriteAllText($launcher, $launcherSource.Replace('#STATE#', $state.Replace("'", "''")))
    }
    Install-LatchetProgram -Source $verifiedExe -Destination $exe
    # PowerShell needs to search the folder and run the CLI without granting access to state or join keys.
    $users = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
    foreach ($path in $installDir, $exe) {
        $acl = Get-Acl -LiteralPath $path
        $acl.SetAccessRule([Security.AccessControl.FileSystemAccessRule]::new($users, 'ReadAndExecute', 'Allow'))
        Set-Acl -LiteralPath $path -AclObject $acl
    }
    Update-LatchetPath $installDir Machine
    if (-not $global:LatchetElevated) { Update-LatchetPath $installDir Process }
    if ($tunOn) { Copy-Item -LiteralPath $verifiedWintun -Destination (Join-Path $installDir 'wintun.dll') -Force }
    $userRoot = if ($global:LatchetCallerLocalAppData) { $global:LatchetCallerLocalAppData } else { [Environment]::GetFolderPath('LocalApplicationData') }
    $migrating = -not $Ephemeral -and -not $previous -and $userRoot -and
        (Test-Path -LiteralPath (Join-Path $userRoot 'Latchet\latchet.exe'))
    # Leave the old proxy serving until registration succeeds. Only SYSTEM
    # can change settings through the new daemon's pipe.
    $deferProxy = $migrating -and $LocalProxy
    Set-LatchetSettings -DeferProxy:$deferProxy
    # The account that started the installer controls the node from a normal
    # PowerShell: the daemon lets it use its pipe, and nothing in the state
    # folder. Other accounts still need administrator rights. An install run
    # as SYSTEM, by a deployment tool, has no account to record and keeps the
    # one recorded before. So does `latchet update`, whoever runs it.
    $operatorSid = if ($global:LatchetCallerSid) { [string]$global:LatchetCallerSid } else { [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }
    $operatorFile = Join-Path $state 'operator.sid'
    if ((Test-LatchetAccountSid $operatorSid) -and -not ($env:LATCHET_UPDATE_PID -and (Test-Path -LiteralPath $operatorFile))) {
        [void][IO.Directory]::CreateDirectory($state)
        [IO.File]::WriteAllText($operatorFile, $operatorSid)
    }
    [IO.File]::WriteAllText($launcher, $launcherSource.Replace('#STATE#', $state.Replace("'", "''")))
    $taskArguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}"' -f $launcher
    $action = New-ScheduledTaskAction -Execute $powerShellExe -Argument $taskArguments
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero)
    Register-ScheduledTask -TaskName $taskName -TaskPath '\' -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -Principal $taskPrincipal -Settings $settings -Force | Out-Null
    try {
        if ($Key) {
            $join = @{ key = $Key; name = $nodeName } | ConvertTo-Json -Compress
            [IO.File]::WriteAllText($joinFile, $join)
        }
        Remove-Item -LiteralPath (Join-Path $installDir 'daemon.log'), (Join-Path $installDir 'daemon.log.1') -ErrorAction SilentlyContinue
        $firstStart = Join-Path $installDir 'first-start'
        [IO.File]::WriteAllText($firstStart, '')
        try {
            Write-LatchetParagraph 'Starting Latchet...'
            Start-ScheduledTask -TaskName $taskName -TaskPath '\'
            $restartTask = $false
        } catch {
            Remove-Item -LiteralPath $firstStart -Force -ErrorAction SilentlyContinue
            throw
        }
        $status = Invoke-LatchetTaskCommand -TaskPrincipal $taskPrincipal -PowerShellExe $powerShellExe -Launcher $launcher -Operation Status -ResultPath $resultPath
        if (-not $status.connected -and $registered -and -not $hadInitialJoinKey -and -not $Ephemeral) {
            $failedCode = if ($status.PSObject.Properties['failed_code']) { [string]$status.failed_code } else { '' }
            if (Test-LatchetRemovedOnServer -LogPath (Join-Path $installDir 'daemon.log') -StateDir $state -FailedCode $failedCode) {
                Write-LatchetParagraph 'This node was removed on the server. Signing in to rejoin...'
                if ((Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue).State -eq 'Running') {
                    try {
                        [void](Invoke-LatchetTaskCommand -TaskPrincipal $taskPrincipal -PowerShellExe $powerShellExe -Launcher $launcher -Operation Stop -ResultPath $resultPath)
                    } catch { }
                    Stop-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue
                }
                Clear-LatchetStaleIdentity -StateDir $state
                Set-LatchetSettings -DeferProxy:$deferProxy
                $registered = $false
                $login = Invoke-LatchetDeviceLogin -LoginExe $exe -DownloadDir $download -Context 'rejoin'
                $Key = $login.Key
                $nodeName = $login.Name
                $networkName = $login.Network
                $join = @{ key = $Key; name = $nodeName } | ConvertTo-Json -Compress
                [IO.File]::WriteAllText($joinFile, $join)
                Remove-Item -LiteralPath (Join-Path $installDir 'daemon.log'), (Join-Path $installDir 'daemon.log.1') -ErrorAction SilentlyContinue
                [IO.File]::WriteAllText($firstStart, '')
                try {
                    Start-ScheduledTask -TaskName $taskName -TaskPath '\'
                } catch {
                    Remove-Item -LiteralPath $firstStart -Force -ErrorAction SilentlyContinue
                    throw
                }
                $status = Invoke-LatchetTaskCommand -TaskPrincipal $taskPrincipal -PowerShellExe $powerShellExe -Launcher $launcher -Operation Status -ResultPath $resultPath
            }
        }
        if (-not $status.configured) {
            Write-LatchetParagraph "Installed $exe." 'Set LATCHET_JOIN and run the installer again to join.'
            Write-LatchetPathNote
            Write-LatchetOtherDaemonWarning
        } elseif ($status.connected) {
            if (-not $Ephemeral) { Remove-LatchetUserInstall }
            if ($deferProxy) {
                $proxy = Invoke-LatchetTaskCommand -TaskPrincipal $taskPrincipal -PowerShellExe $powerShellExe -Launcher $launcher -Operation Proxy -ResultPath $resultPath
                if (-not $proxy.enabled) { throw 'The node connected but its proxy could not start. Check port 7378 and run the installer again.' }
            }
            Write-LatchetResult $status
            Write-LatchetPathNote
            Write-LatchetOtherDaemonWarning
            Write-LatchetParagraph 'The node starts at boot. To stop it:'
            Write-LatchetCommand (Get-LatchetCommandText 'down')
        } else {
            # The launcher starts a node that joined before until it connects.
            if ($registered -and (Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue).State -eq 'Running') {
                throw "Latchet is installed and running, but has not connected yet. It keeps trying. To check on it, run: $(Get-LatchetCommandText 'status')"
            }
            $reported = Get-LatchetDaemonError (Join-Path $installDir 'daemon.log')
            if ($reported) { throw $reported }
            throw 'Timed out after 60s waiting to connect. Check the join key and network, then retry.'
        }
    } catch {
        if ($migrating -and -not $status.connected) {
            Stop-ScheduledTask -TaskName $taskName -TaskPath '\'
            Unregister-ScheduledTask -TaskName $taskName -TaskPath '\' -Confirm:$false
        }
        throw
    } finally {
        Remove-Item -LiteralPath $joinFile -ErrorAction SilentlyContinue
    }
} finally {
    if ($restartTask -or $restartUser) {
        try {
            if ($restartTask) {
                Start-ScheduledTask -TaskName 'Latchet' -TaskPath '\'
            } else {
                Start-Process -FilePath $exe -ArgumentList @('--json', 'up', '--state-dir', ('"{0}"' -f $state)) -WindowStyle Hidden | Out-Null
            }
            Write-LatchetParagraph 'Started the node again, because it was running before.'
        } catch {
            Write-LatchetParagraph 'The node was running before and is stopped now. Fix the problem above, then run the installer again.'
        }
    }
    $env:LATCHET_JOIN = $oldJoin
    [Net.ServicePointManager]::SecurityProtocol = $oldProtocol
    Remove-Item -LiteralPath $download -Recurse -Force -ErrorAction SilentlyContinue
}
# The checks above leave the exit code of their last command behind.
$global:LASTEXITCODE = 0
