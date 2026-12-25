<#
.SYNOPSIS
Records facts about this Windows test machine for the tests W1 to W5 of Provaset. Changes nothing.

.DESCRIPTION
Read docs/WINDOWS_TESTING.md first. The script
  1. shows what it will read and asks whether to go on,
  2. reads it. It switches nothing on or off, installs nothing and opens no connection to another computer,
  3. takes out addresses, looks for secrets and stops without a file when it finds one,
  4. shows the whole result and asks again,
  5. writes one text file and says in plain words what is in it.

This script has never run on a real Windows machine. It was tested with recorded answers on Linux. When
something does not work it says so, writes nothing and leaves the machine as it was.

.PARAMETER Test
The step of docs/WINDOWS_TESTING.md that you are at. It only goes into the name of the file.

.PARAMETER Folder
Where the file goes. Without it: the folder that you are in.

.PARAMETER Yes
Does not ask. Needed over SSH without a screen. The result is still shown.

.EXAMPLE
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Record-Provaset.ps1 -WhatIf
Shows what would be read. Reads nothing and writes nothing.

.EXAMPLE
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Record-Provaset.ps1 -Test W1
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [ValidateSet('W1', 'W2', 'W3', 'W4', 'W5-before', 'W5-installed', 'W5-restarted')]
    [string]$Test = 'W1',
    [string]$Folder = '',
    [switch]$Yes
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

# region PROVASET READER 1.0
# This part stands word for word in Read-ProvasetFacts.ps1 and in Record-Provaset.ps1.
# It only reads. It holds the complete list of what is read: nothing else can be asked for.

$PvsReaderVersion = '1.0'

# Keys below HKEY_LOCAL_MACHINE. Never read: product keys, the registered owner, names of people.
$PvsNt = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$PvsServices = 'SYSTEM\CurrentControlSet\Services'
$PvsControl = 'SYSTEM\CurrentControlSet\Control'

# id in the file -> key, name of the value, form of the answer
$PvsValues = [ordered]@{
    'os.major'        = @($PvsNt, 'CurrentMajorVersionNumber', 'number')
    'os.minor'        = @($PvsNt, 'CurrentMinorVersionNumber', 'number')
    'os.build'        = @($PvsNt, 'CurrentBuildNumber', '^[1-9][0-9]{3,4}$')
    'os.ubr'          = @($PvsNt, 'UBR', 'number')
    'os.display'      = @($PvsNt, 'DisplayVersion', '^[0-9]{2}H[12]$')
    'os.installation' = @($PvsNt, 'InstallationType', '^(Server|Server Core|Client)$')
    'os.edition'      = @($PvsNt, 'EditionID', '^[A-Za-z0-9]{1,64}$')
    'os.arch'         = @("$PvsControl\Session Manager\Environment", 'PROCESSOR_ARCHITECTURE', 'arch')
    'reg.dns_tcp_receive_size'       = @("$PvsServices\DNS\Parameters", 'TcpReceivePacketSize', 'number')
    'reg.http_trailer_support'       = @("$PvsServices\HTTP\Parameters", 'EnableTrailerSupport', 'number')
    'reg.ipv6_disabled_components'   = @("$PvsServices\Tcpip6\Parameters", 'DisabledComponents', 'number')
    'reg.ldap_channel_binding'       = @("$PvsServices\NTDS\Parameters", 'LdapEnforceChannelBinding', 'number')
    'reg.ldap_signing'               = @("$PvsServices\NTDS\Parameters", 'LDAPServerIntegrity', 'number')
    'reg.point_and_print_admin_only' = @('SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint', 'RestrictDriverInstallationToAdministrators', 'number')
    'reg.rdp_enabled'                = @("$PvsControl\Terminal Server", 'fDenyTSConnections', 'opposite')
    'reg.rdp_nla'                    = @("$PvsControl\Terminal Server\WinStations\RDP-Tcp", 'UserAuthentication', 'number')
    'reg.smb1_server'                = @("$PvsServices\LanmanServer\Parameters", 'SMB1', 'number')
    'reg.smb_server_compression_off' = @("$PvsServices\LanmanServer\Parameters", 'DisableCompression', 'number')
    'reg.wintrust_padding_check'     = @('SOFTWARE\Microsoft\Cryptography\Wintrust\Config', 'EnableCertPaddingCheck', 'number or text')
    'reg.wintrust_padding_check_32'  = @('SOFTWARE\Wow6432Node\Microsoft\Cryptography\Wintrust\Config', 'EnableCertPaddingCheck', 'number or text')
    'secureboot.enabled'             = @("$PvsControl\SecureBoot\State", 'UEFISecureBootEnabled', 'yes or no')
    'rights.net_framework'           = @('SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full', 'Release', 'number')
}

$PvsServiceNames = [ordered]@{ 'dns' = 'DNS'; 'http' = 'HTTP'; 'lanmanserver' = 'LanmanServer'; 'spooler' = 'Spooler'; 'sshd' = 'sshd'; 'termservice' = 'TermService'; 'winrm' = 'WinRM' }

# A role counts as installed when one of its services is registered.
$PvsRoles = [ordered]@{ 'ad-cs' = @('CertSvc'); 'ad-ds' = @('NTDS'); 'dns' = @('DNS'); 'hyper-v' = @('vmms'); 'rds' = @('TermServLicensing', 'Tssdis', 'TSGateway'); 'web' = @('W3SVC'); 'wsus' = @('WsusService') }

$PvsRestart = [ordered]@{
    'update.reboot_pending'  = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
    'update.reboot_required' = 'SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
}

$PvsCounts = [ordered]@{
    'rights.uninstall_64' = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
    'rights.uninstall_32' = 'SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
}

# --- the places where the machine is touched ------------------------------------------

function Open-PvsKey {
    param([string]$Path)
    # The 64 bit view, also when a 32 bit program runs this. $false: for reading only.
    $root = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    return $root.OpenSubKey($Path, $false)
}

function Get-PvsFileVersion {
    param([string]$Path)
    $v = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($Path)
    return '{0}.{1}.{2}.{3}' -f $v.FileMajorPart, $v.FileMinorPart, $v.FileBuildPart, $v.FilePrivatePart
}

function Get-PvsPlace {
    param([string]$Name)
    switch ($Name) {
        'system' { return [Environment]::SystemDirectory }
        'programs' { return [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles) }
        'data' { return [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData) }
    }
}

function Get-PvsLines {
    param([string]$Path)
    return @([System.IO.File]::ReadAllLines($Path))
}

function Test-PvsOpen {
    param([string]$Path)
    # Opens a file for reading and closes it again. Not one byte is read.
    $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    $stream.Close()
}

# --- answers --------------------------------------------------------------------------

function New-PvsAnswer {
    param([string]$State, $Value, [string]$Why)
    $a = [ordered]@{ state = $State }
    if ($State -eq 'ok') { $a['value'] = $Value }
    if ($Why) { $a['why'] = $Why }
    return $a
}

function New-PvsFailure {
    # Says what kind of error it was. The text of an error can hold names and is not used.
    param($ErrorRecord)
    $kind = 'Unknown'
    $e = $ErrorRecord.Exception
    while ($null -ne $e) {
        $kind = $e.GetType().Name
        $code = 0
        try { $code = $e.HResult } catch { $code = 0 }
        if ($e -is [System.UnauthorizedAccessException] -or $e -is [System.Security.SecurityException] -or $code -eq -2147024891 -or $code -eq -2147217405) {
            return New-PvsAnswer 'refused' $null 'AccessDenied'
        }
        if ($e -is [System.IO.FileNotFoundException] -or $e -is [System.IO.DirectoryNotFoundException]) {
            return New-PvsAnswer 'missing'
        }
        $e = $e.InnerException
    }
    if ($kind -notmatch '^[A-Za-z][A-Za-z0-9.-]{0,79}$') { $kind = 'Unknown' }
    return New-PvsAnswer 'failed' $null $kind
}

function ConvertTo-PvsForm {
    # Only a value that has the expected form becomes an answer. Any other text of the
    # machine stays where it is: nobody knows what it holds.
    param($Value, [string]$Form)
    $odd = New-PvsAnswer 'failed' $null 'UnexpectedForm'
    if ($Form -eq 'arch') {
        switch -CaseSensitive ([string]$Value) {
            'AMD64' { return New-PvsAnswer 'ok' 'x64' }
            'ARM64' { return New-PvsAnswer 'ok' 'arm64' }
            'x86' { return New-PvsAnswer 'ok' 'x86' }
        }
        return $odd
    }
    if ($Form.StartsWith('^')) {
        if ($Value -is [string] -and $Value -cmatch $Form -and -not $Value.EndsWith("`n")) { return New-PvsAnswer 'ok' $Value }
        return $odd
    }
    if ($Form -eq 'number or text' -and $Value -is [string]) {
        if ($Value -cmatch '^[0-9]{1,10}$' -and -not $Value.EndsWith("`n")) { return New-PvsAnswer 'ok' $Value }
        return $odd
    }
    if ($Value -isnot [int] -and $Value -isnot [long]) { return $odd }
    $n = [long]$Value
    if ($n -lt 0 -and $Value -is [int]) { $n = $n + 4294967296 } # the registry has no sign
    if ($n -lt 0 -or $n -gt 4294967295) { return $odd }
    if ($Form -eq 'yes or no') { return New-PvsAnswer 'ok' ($n -ne 0) }
    if ($Form -eq 'opposite') { if ($n -eq 0) { return New-PvsAnswer 'ok' 1 } else { return New-PvsAnswer 'ok' 0 } }
    return New-PvsAnswer 'ok' $n
}

function Read-PvsValue {
    param([string]$Path, [string]$Name, [string]$Form)
    $key = $null
    try {
        $key = Open-PvsKey -Path $Path
        if ($null -eq $key) { return New-PvsAnswer 'missing' }
        $value = $key.GetValue($Name, $null)
        if ($null -eq $value) { return New-PvsAnswer 'missing' }
        return ConvertTo-PvsForm -Value $value -Form $Form
    }
    catch { return New-PvsFailure $_ }
    finally { if ($null -ne $key) { $key.Close() } }
}

function Read-PvsKey {
    # Whether a key is there, or how many keys are below it. Never their names.
    param([string]$Path, [switch]$Count)
    $key = $null
    try {
        $key = Open-PvsKey -Path $Path
        if ($Count) {
            if ($null -eq $key) { return New-PvsAnswer 'missing' }
            return New-PvsAnswer 'ok' ([long]$key.SubKeyCount)
        }
        return New-PvsAnswer 'ok' ($null -ne $key)
    }
    catch { return New-PvsFailure $_ }
    finally { if ($null -ne $key) { $key.Close() } }
}

function Read-PvsRole {
    param([string[]]$Service)
    $doubt = $null
    foreach ($name in $Service) {
        $a = Read-PvsValue -Path "$PvsServices\$name" -Name 'Start' -Form 'number'
        if ($a.state -eq 'ok') { return New-PvsAnswer 'ok' $true }
        if ($a.state -ne 'missing') { $doubt = $a }
    }
    if ($null -ne $doubt) { return $doubt }
    return New-PvsAnswer 'ok' $false
}

function Read-PvsRunning {
    param([string]$Service, $Start)
    if ($Start.state -ne 'ok') { return New-PvsAnswer $Start.state $null $Start['why'] }
    try {
        $s = Get-Service -Name $Service -ErrorAction Stop
        return New-PvsAnswer 'ok' ([string]$s.Status -eq 'Running')
    }
    catch {
        # The service is registered. An account with few rights is told that there is none.
        $a = New-PvsFailure $_
        if ($a.state -eq 'refused') { return $a }
        return New-PvsAnswer 'failed' $null 'NotListed'
    }
}

function Read-PvsUpdates {
    try {
        $list = New-Object System.Collections.ArrayList
        foreach ($fix in @(Get-CimInstance -ClassName Win32_QuickFixEngineering -ErrorAction Stop)) {
            $id = [string]$fix.HotFixID
            if ($id -cnotmatch '^KB[0-9]{5,9}$') { continue }
            $entry = [ordered]@{ id = $id }
            $on = $fix.InstalledOn
            $day = [datetime]::MinValue
            if ($on -is [datetime]) { $day = $on }
            elseif ($on) { [void][datetime]::TryParseExact([string]$on, 'M/d/yyyy', [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::None, [ref]$day) }
            if ($day.Year -gt 2000 -and $day.Year -lt 2200) { $entry['installed'] = $day.ToString('yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture) }
            [void]$list.Add($entry)
        }
        return New-PvsAnswer 'ok' $list.ToArray()
    }
    catch { return New-PvsFailure $_ }
}

function Read-PvsLastBoot {
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        if ($os.LastBootUpTime -isnot [datetime]) { return New-PvsAnswer 'failed' $null 'UnexpectedForm' }
        return New-PvsAnswer 'ok' (ConvertTo-PvsTime $os.LastBootUpTime)
    }
    catch { return New-PvsFailure $_ }
}

function ConvertTo-PvsTime {
    param([datetime]$Time)
    return $Time.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [System.Globalization.CultureInfo]::InvariantCulture)
}

function Read-PvsListeners {
    try {
        $seen = @{}
        $list = New-Object System.Collections.ArrayList
        $all = @(Get-NetTCPConnection -State Listen -ErrorAction Stop | ForEach-Object { , @('tcp', $_) })
        $all += @(Get-NetUDPEndpoint -ErrorAction Stop | ForEach-Object { , @('udp', $_) })
        foreach ($pair in $all) {
            $address = $null
            if (-not [System.Net.IPAddress]::TryParse(([string]$pair[1].LocalAddress).Split('%')[0], [ref]$address)) { return New-PvsAnswer 'failed' $null 'UnexpectedForm' }
            $entry = [ordered]@{ proto = $pair[0]; address = $address.ToString(); port = [int]$pair[1].LocalPort }
            $id = '{0} {1} {2}' -f $entry.proto, $entry.address, $entry.port
            if (-not $seen.ContainsKey($id)) { $seen[$id] = $true; [void]$list.Add($entry) }
        }
        return New-PvsAnswer 'ok' $list.ToArray()
    }
    catch { return New-PvsFailure $_ }
}

function Read-PvsOldCertificate {
    # Whether the firmware has revoked the certificate of 2011. Needs an administrator.
    try {
        $dbx = Get-SecureBootUEFI -Name dbx -ErrorAction Stop
        $text = [System.Text.Encoding]::ASCII.GetString([byte[]]$dbx.Bytes)
        return New-PvsAnswer 'ok' ($text.Contains('Microsoft Windows Production PCA 2011'))
    }
    catch {
        if ($_.Exception -is [System.PlatformNotSupportedException]) { return New-PvsAnswer 'missing' }
        return New-PvsFailure $_
    }
}

function Read-PvsFile {
    param([string]$Path, [string]$What)
    try {
        if ($What -eq 'version') { return ConvertTo-PvsForm -Value (Get-PvsFileVersion -Path $Path) -Form '^[0-9]{1,5}(\.[0-9]{1,7}){3}$' }
        Test-PvsOpen -Path $Path
        return New-PvsAnswer 'ok' $true
    }
    catch { return New-PvsFailure $_ }
}

function Read-PvsSmbSettings {
    try { [void](Get-SmbServerConfiguration -ErrorAction Stop); return New-PvsAnswer 'ok' $true }
    catch { return New-PvsFailure $_ }
}

function Read-PvsSshServer {
    # Six questions with yes or no about the settings of the SSH server. No line of the file is copied.
    param([System.Collections.IDictionary]$Answers)
    $ids = 'ssh.block_present', 'ssh.force_command', 'ssh.permit_tty_no', 'ssh.tcp_forwarding_no', 'ssh.only_public_key', 'ssh.password_off_everywhere'
    try { $lines = Get-PvsLines -Path ((Get-PvsPlace 'data') + '\ssh\sshd_config') }
    catch {
        $a = New-PvsFailure $_
        foreach ($id in $ids) { $Answers[$id] = $a }
        return
    }
    $found = @{}
    $where = 'all'
    foreach ($line in $lines) {
        $line = $line.Trim()
        if ($line -eq '' -or $line.StartsWith('#')) { continue }
        $words = @($line -split '[\s=]+', 2)
        $key = $words[0].ToLowerInvariant()
        $value = ''
        if ($words.Count -gt 1) { $value = $words[1].Trim().Trim('"').ToLowerInvariant() }
        if ($key -eq 'match') {
            $where = 'other'
            if ($value -match '^user\s+"?provaset"?$') { $where = 'provaset'; $found['ssh.block_present'] = $true }
            elseif ($value -eq 'all') { $where = 'all' }
            continue
        }
        # The first value counts, as sshd reads it.
        if ($where -eq 'provaset') {
            if ($key -eq 'forcecommand' -and -not $found.ContainsKey('ssh.force_command')) { $found['ssh.force_command'] = ($value -ne '' -and $value -ne 'none') }
            if ($key -eq 'permittty' -and -not $found.ContainsKey('ssh.permit_tty_no')) { $found['ssh.permit_tty_no'] = ($value -eq 'no') }
            if ($key -eq 'allowtcpforwarding' -and -not $found.ContainsKey('ssh.tcp_forwarding_no')) { $found['ssh.tcp_forwarding_no'] = ($value -eq 'no') }
            if ($key -eq 'authenticationmethods' -and -not $found.ContainsKey('ssh.only_public_key')) { $found['ssh.only_public_key'] = ($value -eq 'publickey') }
        }
        if ($where -eq 'all' -and $key -eq 'passwordauthentication' -and -not $found.ContainsKey('ssh.password_off_everywhere')) { $found['ssh.password_off_everywhere'] = ($value -eq 'no') }
    }
    foreach ($id in $ids) { $Answers[$id] = New-PvsAnswer 'ok' ([bool]$found[$id]) }
}

function Read-PvsTask {
    param([System.Collections.IDictionary]$Answers, [string]$Account)
    try {
        $task = @(Get-ScheduledTask -TaskPath '\Provaset\' -ErrorAction Stop)[0]
        $Answers['task.present'] = New-PvsAnswer 'ok' ($null -ne $task)
        if ($null -eq $task) { $Answers['task.as_system'] = New-PvsAnswer 'missing' }
        else { $Answers['task.as_system'] = New-PvsAnswer 'ok' ([string]$task.Principal.UserId -in @('SYSTEM', 'S-1-5-18', 'NT AUTHORITY\SYSTEM')) }
    }
    catch {
        $a = New-PvsFailure $_
        # "Not found" from an ordinary account can also mean that it may not see the task.
        if ($a.state -eq 'failed' -and $Account -ne 'standard') { $a = New-PvsAnswer 'missing' }
        $Answers['task.present'] = $a
        $Answers['task.as_system'] = $a
    }
}

function Read-PvsGuard {
    # Whether somebody who is no administrator may change a file or a folder.
    param([string]$Path)
    try {
        $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
        # SYSTEM, Administrators, TrustedInstaller, and the place holder for the owner
        $trusted = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464', 'S-1-3-0')
        $sid = [System.Security.Principal.SecurityIdentifier]
        if ($acl.GetOwner($sid).Value -notin $trusted) { return New-PvsAnswer 'ok' $true }
        # write, append, delete below, delete, change rights, take ownership, everything, write in general
        $write = 0x2 -bor 0x4 -bor 0x40 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
        foreach ($rule in $acl.GetAccessRules($true, $true, $sid)) {
            if ([string]$rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $trusted -and (([int]$rule.FileSystemRights) -band $write) -ne 0) { return New-PvsAnswer 'ok' $true }
        }
        return New-PvsAnswer 'ok' $false
    }
    catch {
        if ($_.Exception -is [System.Management.Automation.ItemNotFoundException]) { return New-PvsAnswer 'missing' }
        return New-PvsFailure $_
    }
}

function Get-PvsAccount {
    $me = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    if ($me.IsSystem) { return 'system' }
    $rights = New-Object System.Security.Principal.WindowsPrincipal($me)
    if ($rights.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) { return 'administrator' }
    return 'standard'
}

function Get-PvsAnswers {
    param([string]$Account)
    $a = [ordered]@{}
    foreach ($id in $PvsValues.Keys) { $v = $PvsValues[$id]; $a[$id] = Read-PvsValue -Path $v[0] -Name $v[1] -Form $v[2] }
    foreach ($id in $PvsRestart.Keys) { $a[$id] = Read-PvsKey -Path $PvsRestart[$id] }
    $renames = Read-PvsValue -Path "$PvsControl\Session Manager" -Name 'PendingFileRenameOperations' -Form 'number'
    # The value lists files. Only whether it is there is kept.
    if ($renames.state -eq 'missing') { $a['update.file_renames'] = New-PvsAnswer 'ok' $false }
    elseif ($renames.state -eq 'refused') { $a['update.file_renames'] = $renames }
    else { $a['update.file_renames'] = New-PvsAnswer 'ok' $true }
    $a['update.kb'] = Read-PvsUpdates
    $a['update.last_boot'] = Read-PvsLastBoot
    $system = Get-PvsPlace 'system'
    $a['update.kernel_file'] = Read-PvsFile -Path "$system\ntoskrnl.exe" -What 'version'
    foreach ($id in $PvsServiceNames.Keys) {
        $name = $PvsServiceNames[$id]
        $start = Read-PvsValue -Path "$PvsServices\$name" -Name 'Start' -Form 'number'
        if ($start.state -eq 'ok' -and $start.value -gt 4) { $start = New-PvsAnswer 'failed' $null 'UnexpectedForm' }
        $a["svc.$id.start"] = $start
        $a["svc.$id.running"] = Read-PvsRunning -Service $name -Start $start
    }
    foreach ($id in $PvsRoles.Keys) { $a["role.$id"] = Read-PvsRole -Service $PvsRoles[$id] }
    foreach ($id in $PvsCounts.Keys) { $a[$id] = Read-PvsKey -Path $PvsCounts[$id] -Count }
    $a['net.listeners'] = Read-PvsListeners
    $a['secureboot.ca2011_in_dbx'] = Read-PvsOldCertificate
    $a['rights.smb_settings'] = Read-PvsSmbSettings
    $a['rights.iis_config'] = Read-PvsFile -Path "$system\inetsrv\config\applicationHost.config" -What 'open'
    $a['ssh.server_file'] = Read-PvsFile -Path "$system\OpenSSH\sshd.exe" -What 'version'
    Read-PvsSshServer -Answers $a
    Read-PvsTask -Answers $a -Account $Account
    $data = Get-PvsPlace 'data'
    $a['guard.program_writable_by_others'] = Read-PvsGuard -Path ((Get-PvsPlace 'programs') + '\Provaset')
    $a['guard.facts_writable_by_others'] = Read-PvsGuard -Path "$data\Provaset\facts.json"
    $a['guard.ssh_config_writable_by_others'] = Read-PvsGuard -Path "$data\ssh\sshd_config"
    $a['guard.ssh_key_writable_by_others'] = Read-PvsGuard -Path "$data\ssh\provaset_authorized_keys"
    return $a
}

# --- the file -------------------------------------------------------------------------

function ConvertTo-PvsJson {
    # Writes text, numbers, yes and no, lists and tables. ConvertTo-Json of Windows PowerShell 5.1
    # turns a list with one entry into something else, so it is not used.
    param($Value)
    if ($null -eq $Value) { throw 'an answer without a value' }
    if ($Value -is [bool]) { if ($Value) { return 'true' } else { return 'false' } }
    if ($Value -is [int] -or $Value -is [long]) { return ([long]$Value).ToString([System.Globalization.CultureInfo]::InvariantCulture) }
    if ($Value -is [string]) {
        $b = New-Object System.Text.StringBuilder
        [void]$b.Append('"')
        foreach ($c in $Value.ToCharArray()) {
            $n = [int]$c
            if ($c -eq '"' -or $c -eq '\') { [void]$b.Append('\').Append($c) }
            elseif ($n -lt 32 -or $n -gt 126) { [void]$b.Append('\u' + $n.ToString('x4')) }
            else { [void]$b.Append($c) }
        }
        return $b.Append('"').ToString()
    }
    if ($Value -is [System.Collections.IDictionary]) {
        $parts = foreach ($k in $Value.Keys) { (ConvertTo-PvsJson ([string]$k)) + ':' + (ConvertTo-PvsJson $Value[$k]) }
        return '{' + (@($parts) -join ',') + '}'
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $parts = foreach ($v in $Value) { ConvertTo-PvsJson $v }
        return '[' + (@($parts) -join ',') + ']'
    }
    throw 'an answer of an unknown type'
}

function ConvertTo-PvsDocument {
    # One answer on each line, so that a person can read the file.
    param([System.Collections.IDictionary]$Head, [System.Collections.IDictionary]$Answers)
    $lines = New-Object System.Collections.ArrayList
    foreach ($k in $Head.Keys) { [void]$lines.Add(' ' + (ConvertTo-PvsJson $k) + ': ' + (ConvertTo-PvsJson $Head[$k])) }
    $inner = foreach ($k in ($Answers.Keys | Sort-Object)) { '  ' + (ConvertTo-PvsJson $k) + ': ' + (ConvertTo-PvsJson $Answers[$k]) }
    [void]$lines.Add(' "answers": {' + "`n" + (@($inner) -join ",`n") + "`n }")
    return "{`n" + ($lines.ToArray() -join ",`n") + "`n}`n"
}

function New-PvsHead {
    param([string]$Recorder, [string]$Account, [string]$Through)
    return [ordered]@{
        kind = 'provaset-facts'; schema_version = '1.0'; family = 'windows'
        recorder = [ordered]@{ name = $Recorder; version = $PvsReaderVersion }
        collected_at = (ConvertTo-PvsTime ([datetime]::UtcNow)); account = $Account; through = $Through
    }
}

function Find-PvsSecret {
    # The last look before anything leaves this script. Returns the kind of what was found, or nothing.
    param([string]$Text)
    $signs = [ordered]@{
        'the test word for planted passwords' = 'PVS-MARKER'
        'a private key'                       = '-----BEGIN|PRIVATE KEY'
        'a password'                          = '(?i)(passw(or)?d|passwd|pwd|secret|community|token)["'']?\s*[:=]\s*["'']?[^"''\s,}]'
        'a stored password'                   = '\$(1|5|6|9|2[aby])\$|(?i)\bENC\s|(?i)password 7'
        'an address with a password'          = '://[^/\s"]*:[^/\s"]*@'
        'a mail address'                      = '[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\.[A-Za-z]{2,}'
        'the number of an account'            = 'S-1-5-21-'
        'a product key'                       = '\b([A-Z0-9]{5}-){4}[A-Z0-9]{5}\b'
        'a path'                              = '[A-Za-z]:\\\\|\\\\\\\\'
    }
    foreach ($what in $signs.Keys) { if ($Text -cmatch $signs[$what]) { return $what } }
    return $null
}

function Test-PvsSystem {
    # Returns why this script cannot work here, in words for a person, or nothing.
    if ($PSVersionTable.PSVersion.Major -lt 5) { return 'This Windows has an old PowerShell (' + $PSVersionTable.PSVersion + '). Version 5.1 is needed.' }
    if ([string]$ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { return 'A rule on this machine limits what PowerShell scripts may do (language mode ' + $ExecutionContext.SessionState.LanguageMode + '). The script would give wrong answers. Use a test machine without that rule.' }
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { return 'This is the 32 bit PowerShell on a 64 bit Windows. Close this window and start "Windows PowerShell" without "(x86)" in its name.' }
    return $null
}
# endregion PROVASET READER

# What is read, in words for a person. Every question of the file belongs to one line.
$PvsPlan = @(
    @('os.', 'Which Windows this is: release, build, number of the last update, edition, processor type'),
    @('update.', 'Which updates are installed and when, whether a restart is due, when the machine was started last'),
    @('reg.', 'Twelve settings of the registry that decide about known flaws, for example old file sharing (SMB 1)'),
    @('svc.', 'Seven services: whether they exist, start with Windows, and run'),
    @('role.', 'Seven roles of a server: whether they are installed'),
    @('net.', 'Which network ports are open. Addresses of this machine are replaced'),
    @('secureboot.', 'Whether Secure Boot is on, and whether an old certificate is revoked'),
    @('rights.', 'Whether this account may open some places. Only yes, no or a number, never what is in them'),
    @('ssh.', 'Whether the SSH server is there and set up as Provaset needs it. No line of its settings is copied'),
    @('task.', 'Whether the task of Provaset is there'),
    @('guard.', 'Whether an ordinary account could change the files of Provaset')
)

$DoNotAsk = [bool]$Yes

function Write-Plain { param([string]$Text) Write-Host $Text }

function Show-Plan {
    Write-Plain ''
    Write-Plain 'PROVASET RECORDER FOR WINDOWS. It reads and changes nothing.'
    Write-Plain ''
    Write-Plain 'It will read:'
    foreach ($line in $PvsPlan) { Write-Plain ('  - ' + $line[1]) }
    Write-Plain ''
    Write-Plain 'It will NOT read: names of people, computers or domains, passwords, keys, product keys,'
    Write-Plain 'serial numbers, documents, browser data, mail. It opens no connection to another computer.'
    Write-Plain ''
}

function Read-Consent {
    param([string]$Question)
    if ($DoNotAsk) { return $true }
    $answer = ''
    try { $answer = Read-Host ($Question + ' Type yes or no') }
    catch { throw 'Nobody can be asked in this window. Start the script again with -Yes at the end.' }
    return ([string]$answer).Trim() -in @('yes', 'y')
}

function Hide-PvsAddress {
    # Every address of this machine becomes an example address. "All addresses" and "only this
    # machine" stay, because they decide who can reach a port. Returns how many were replaced.
    param([System.Collections.IDictionary]$Answers)
    $listeners = $Answers['net.listeners']
    if ($listeners.state -ne 'ok') { return 0 }
    $known = @{}
    foreach ($entry in $listeners.value) {
        $ip = [System.Net.IPAddress]::Parse($entry.address)
        if ([System.Net.IPAddress]::IsLoopback($ip) -or $ip.Equals([System.Net.IPAddress]::Any) -or $ip.Equals([System.Net.IPAddress]::IPv6Any)) { continue }
        if (-not $known.ContainsKey($entry.address)) {
            $n = $known.Count + 1
            if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) { $known[$entry.address] = '192.0.2.' + (($n - 1) % 254 + 1) }
            else { $known[$entry.address] = '2001:db8::' + $n.ToString('x') }
        }
        $entry.address = $known[$entry.address]
    }
    return $known.Count
}

function Hide-PvsName {
    # No question asks for a name. This is a second look: an answer that is the name of the
    # computer, the user or the domain is thrown away. Returns how many there were.
    param([System.Collections.IDictionary]$Answers)
    $common = 'server', 'server core', 'client', 'x64', 'x86', 'arm64'
    $names = @($env:COMPUTERNAME, $env:USERNAME, $env:USERDOMAIN, $env:USERDNSDOMAIN) | Where-Object { $_ -and $_.Length -gt 2 -and $_.ToLowerInvariant() -notin $common }
    $count = 0
    foreach ($id in @($Answers.Keys)) {
        $a = $Answers[$id]
        if ($a.state -eq 'ok' -and $a.value -is [string] -and $a.value -in $names) {
            $Answers[$id] = New-PvsAnswer 'failed' $null 'HoldsAName'
            $count++
        }
    }
    return $count
}

function Get-PvsTarget {
    # A new name for each run. An older file is never touched.
    param([string]$Folder, [string]$Test, [string]$Account)
    $place = $Folder
    if (-not $place) { $place = (Get-Location -PSProvider FileSystem).ProviderPath }
    if (-not (Test-Path -LiteralPath $place -PathType Container)) { throw "The folder $place does not exist." }
    $place = (Resolve-Path -LiteralPath $place).ProviderPath
    foreach ($n in 1..99) {
        $extra = ''
        if ($n -gt 1) { $extra = "-$n" }
        $path = Join-Path $place ("provaset-facts-$Test-$Account$extra.json")
        if (-not (Test-Path -LiteralPath $path)) { return $path }
    }
    throw "There are already 99 recorded files in $place. Use another folder: -Folder"
}

function Save-PvsText {
    param([string]$Path, [string]$Text)
    # CreateNew: fails when the file exists, also when it appears in this very moment.
    $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($Text)
    $stream = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write)
    try { $stream.Write($bytes, 0, $bytes.Length) }
    catch {
        # A full disk: half a file is worse than none. It is the one that this script has just made.
        $stream.Close()
        [System.IO.File]::Delete($Path)
        throw
    }
    finally { $stream.Close() }
}

function Get-PvsWord {
    param([System.Collections.IDictionary]$Answers, [string]$Id, [string]$IfTrue, [string]$IfFalse)
    $a = $Answers[$Id]
    if ($a.state -eq 'missing') { return $IfFalse }
    if ($a.state -ne 'ok') { return 'NOT KNOWN (' + $a.state + ')' }
    if ($a.value) { return $IfTrue }
    return $IfFalse
}

function Show-Summary {
    param([System.Collections.IDictionary]$Answers, [string]$Account, [int]$Replaced, [string]$Path)
    $count = @{ ok = 0; missing = 0; refused = 0; failed = 0 }
    foreach ($id in $Answers.Keys) { $count[$Answers[$id].state]++ }
    $build = @('os.major', 'os.minor', 'os.build', 'os.ubr') | ForEach-Object { if ($Answers[$_].state -eq 'ok') { [string]$Answers[$_].value } else { '?' } }
    Write-Plain ''
    Write-Plain 'SUMMARY'
    Write-Plain ('  Windows build:       ' + ($build -join '.'))
    Write-Plain ('  Restart waiting:     ' + $(if ((Get-PvsWord $Answers 'update.reboot_pending' 'yes' 'no') -eq 'yes' -or (Get-PvsWord $Answers 'update.reboot_required' 'yes' 'no') -eq 'yes') { 'yes' } else { Get-PvsWord $Answers 'update.reboot_pending' 'yes' 'no' }))
    Write-Plain ('  Account:             ' + $Account)
    Write-Plain ('  Questions answered:  ' + ($count.ok + $count.missing) + ' of ' + $Answers.Count + ' (' + $count.missing + ' times the answer is "not there")')
    Write-Plain ('  Refused by Windows:  ' + $count.refused + '. That is normal for an ordinary account')
    Write-Plain ('  Did not work:        ' + $count.failed)
    foreach ($id in $Answers.Keys) { if ($Answers[$id].state -eq 'failed') { Write-Plain ('      ' + $id + ' (' + $Answers[$id]['why'] + ')') } }
    Write-Plain ('  Addresses replaced:  ' + $Replaced)
    if ($Path) { Write-Plain ('  File:                ' + $Path) }
    Write-Plain '  Nothing on this machine was changed, apart from this one new file.'
}

try {
    $reason = Test-PvsSystem
    if ($reason) { throw $reason }
    Show-Plan
    if ($WhatIfPreference) {
        Write-Plain 'You asked only to look (-WhatIf). Nothing was read and nothing was written.'
        exit 0
    }
    if (-not (Read-Consent 'Read these things now?')) {
        Write-Plain 'Stopped. Nothing was read and nothing was written.'
        exit 1
    }
    $account = Get-PvsAccount
    $through = 'console'
    if ($env:SSH_CONNECTION) { $through = 'ssh' }
    $target = Get-PvsTarget -Folder $Folder -Test $Test -Account $account
    Write-Plain 'Reading. This can take a minute.'
    $answers = Get-PvsAnswers -Account $account
    $replaced = (Hide-PvsAddress -Answers $answers) + (Hide-PvsName -Answers $answers)
    $head = New-PvsHead -Recorder 'record-provaset' -Account $account -Through $through
    $head['test'] = $Test
    $head['replaced'] = $replaced
    $text = ConvertTo-PvsDocument -Head $head -Answers $answers
    $secret = Find-PvsSecret -Text $text
    if ($secret) {
        Write-Plain ''
        Write-Plain ('STOPPED. The result holds something that looks like ' + $secret + '.')
        Write-Plain 'No file was written. Please report this sentence, and nothing else from this machine.'
        exit 3
    }
    Write-Plain ''
    Write-Plain 'This is the whole content of the file:'
    Write-Plain ''
    Write-Plain $text
    Show-Summary -Answers $answers -Account $account -Replaced $replaced -Path ''
    Write-Plain ''
    if (-not (Read-Consent "Write this to $target ?")) {
        Write-Plain 'Stopped. No file was written.'
        exit 1
    }
    if (-not $PSCmdlet.ShouldProcess($target, 'Write one new file')) {
        Write-Plain 'Stopped. No file was written.'
        exit 1
    }
    Save-PvsText -Path $target -Text $text
    Write-Plain ''
    Write-Plain ('Done. The file is ' + $target)
    Write-Plain 'Open it with Notepad and read it before you give it to anybody. docs/WINDOWS_TESTING.md says how.'
    exit 0
}
catch {
    Write-Plain ''
    Write-Plain 'THE SCRIPT STOPPED AND WROTE NOTHING. The machine is as it was before.'
    Write-Plain ('Reason: ' + $_.Exception.Message)
    Write-Plain ('Place:  line ' + $_.InvocationInfo.ScriptLineNumber + ', ' + $_.Exception.GetType().Name)
    Write-Plain 'This script has never run on a real Windows before, so a mistake in it is likely.'
    Write-Plain 'Please report the two lines above. Do not try to repair the machine: nothing was changed.'
    exit 2
}
