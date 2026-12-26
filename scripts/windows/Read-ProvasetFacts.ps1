<#
.SYNOPSIS
Reads the facts that Provaset needs about this Windows machine and prints them. Changes no setting.

.DESCRIPTION
Prints one JSON document between two marker lines. It takes no parameters and no input: what it reads
is the closed list below. It is meant for the scheduled task and for the forced program of the SSH
account (docs/PLATFORMS.md 3.2). A person who wants to record a test machine uses Record-Provaset.ps1.

This script has never run on a real Windows machine. It was tested with recorded answers on Linux.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

# region PROVASET READER 1.1
# This part stands word for word in Read-ProvasetFacts.ps1 and in Record-Provaset.ps1.
# It only reads. It holds the complete list of what is read: nothing else can be asked for.

$PvsReaderVersion = '1.1'

# Keys below HKEY_LOCAL_MACHINE. Never asked for: product keys, the registered owner, names of people.
$PvsNt = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$PvsServices = 'SYSTEM\CurrentControlSet\Services'
$PvsControl = 'SYSTEM\CurrentControlSet\Control'
$PvsCbs = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing'

$PvsVersion = '^[0-9]{1,5}(\.[0-9]{1,7}){3}$'
# The name of an edition is made of these words and nothing else, so the name of a person cannot pass.
$PvsEdition = '^(Server|Enterprise|Professional|Education|Core|IoT|Cloud|PPIPro)(Standard|Datacenter|Solution|Turbine|Storage|Workgroup|Web|Rdsh|HyperCore|HyperV|AzureStackHCI|Enterprise|Education|Workstation|SingleLanguage|CountrySpecific|Edition|UAP|Eval|ACor|Cor){0,4}(N|S|SN|G|GN|K|SK)?(Eval)?$'
# Seconds for one question to the management interface of Windows.
$PvsPatience = 120

# id in the file -> key, name of the value, form of the answer
$PvsValues = [ordered]@{
    'os.major'        = @($PvsNt, 'CurrentMajorVersionNumber', 'number')
    'os.minor'        = @($PvsNt, 'CurrentMinorVersionNumber', 'number')
    'os.build'        = @($PvsNt, 'CurrentBuildNumber', '^[1-9][0-9]{3,4}$')
    'os.ubr'          = @($PvsNt, 'UBR', 'number')
    'os.display'      = @($PvsNt, 'DisplayVersion', '^[0-9]{2}H[12]$')
    'os.installation' = @($PvsNt, 'InstallationType', '^(Server|Server Core|Client)$')
    'os.edition'      = @($PvsNt, 'EditionID', $PvsEdition)
    'os.arch'         = @("$PvsControl\Session Manager\Environment", 'PROCESSOR_ARCHITECTURE', 'arch')
    'update.lcu_version' = @($PvsNt, 'LCUVer', $PvsVersion)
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
    'update.packages_pending'   = "$PvsCbs\PackagesPending"
    'update.reboot_in_progress' = "$PvsCbs\RebootInProgress"
    'update.reboot_pending'     = "$PvsCbs\RebootPending"
    'update.reboot_required'    = 'SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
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

function Get-PvsSids {
    # The groups of the account that runs this, also the ones that it has and does not use. They stay in
    # memory: only one word and one yes or no is made of them.
    param([switch]$Unused)
    $kind = [System.Security.Claims.ClaimTypes]::GroupSid
    if ($Unused) { $kind = [System.Security.Claims.ClaimTypes]::DenyOnlySid }
    return @([System.Security.Principal.WindowsIdentity]::GetCurrent().Claims | Where-Object { $_.Type -eq $kind } | ForEach-Object { $_.Value })
}

function Get-PvsShell {
    # The version of PowerShell, the language of Windows, and the language that dates and numbers follow
    return @([string]$PSVersionTable.PSVersion, [System.Globalization.CultureInfo]::InstalledUICulture.Name, [System.Globalization.CultureInfo]::CurrentCulture.Name)
}

function Get-PvsAgentRestart {
    # Asks the Windows Update Agent of this machine. It looks for no updates and needs no network.
    return (New-Object -ComObject 'Microsoft.Update.SystemInfo').RebootRequired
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
    # -File: a file was read, so "not found" is an answer. Anywhere else it is an error like others, for
    # example a part of PowerShell that is not there.
    param($ErrorRecord, [switch]$File)
    $kind = 'Unknown'
    # The category is the same in every language. An error of the management interface of Windows
    # (CimException) carries its number only in the id of the error, not in the exception.
    $category = [string]$ErrorRecord.CategoryInfo.Category
    $code = ''
    if ([string]$ErrorRecord.FullyQualifiedErrorId -match '(?i)\bHRESULT (0x[0-9A-F]{8})\b') { $code = $Matches[1].ToLowerInvariant() }
    if ($category -eq 'PermissionDenied') { return New-PvsAnswer 'refused' $null 'AccessDenied' }
    $e = $ErrorRecord.Exception
    while ($null -ne $e) {
        $kind = $e.GetType().Name
        $number = ''
        try { $number = '0x{0:x8}' -f $e.HResult } catch { $number = '' }
        # Numbers that begin with 0x8013 are of .NET and say no more than the kind
        if ($number -and -not $number.StartsWith('0x8013')) { $code = $number }
        if ($e -is [System.UnauthorizedAccessException] -or $e -is [System.Security.SecurityException] -or $code -eq '0x80070005' -or $code -eq '0x80041003') {
            return New-PvsAnswer 'refused' $null 'AccessDenied'
        }
        if ($File -and ($e -is [System.IO.FileNotFoundException] -or $e -is [System.IO.DirectoryNotFoundException])) {
            return New-PvsAnswer 'missing'
        }
        $e = $e.InnerException
    }
    if ($category -and $category -ne 'NotSpecified') { $kind = "$kind.$category" }
    if ($code) { $kind = "$kind.$code" }
    if ($kind -notmatch '^[A-Za-z][A-Za-z0-9.-]{0,79}$') { $kind = 'Unknown' }
    return New-PvsAnswer 'failed' $null $kind
}

function Test-PvsNothingFound {
    # "There is none", in every language
    param($ErrorRecord)
    return [string]$ErrorRecord.CategoryInfo.Category -eq 'ObjectNotFound'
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
        if ($a.state -eq 'failed' -and (Test-PvsNothingFound $_)) { return New-PvsAnswer 'failed' $null 'NotListed' }
        return $a
    }
}

function ConvertTo-PvsDay {
    # The day on which an update was installed, from the text that Windows gives. Windows has more than one
    # way to write it. The sign between the numbers tells them apart: 12/9/2026, 9.12.2026, 9-12-2026, 2026-12-09.
    param([string]$Text)
    $day = [datetime]::MinValue
    $invariant = [System.Globalization.CultureInfo]::InvariantCulture
    if ($Text -match '^[0-9A-Fa-f]{16}$') {
        try { $day = [datetime]::FromFileTimeUtc([Convert]::ToInt64($Text, 16)) } catch { return $null }
    }
    elseif (-not [datetime]::TryParseExact($Text, [string[]]@('M/d/yyyy', 'd.M.yyyy', 'd-M-yyyy', 'yyyy-M-d'), $invariant, [System.Globalization.DateTimeStyles]::None, [ref]$day)) { return $null }
    if ($day.Year -le 2000 -or $day.Year -ge 2200) { return $null }
    return $day.ToString('yyyy-MM-dd', $invariant)
}

function Read-PvsUpdates {
    try {
        $list = New-Object System.Collections.ArrayList
        # Only two properties are asked for. Windows adds the key of the list by itself, and the name of the computer is part of it.
        foreach ($fix in @(Get-CimInstance -ClassName Win32_QuickFixEngineering -Property HotFixID, InstalledOn -OperationTimeoutSec $PvsPatience -ErrorAction Stop)) {
            $id = [string]$fix.HotFixID
            if ($id -cnotmatch '^KB[0-9]{5,9}$' -or $id.EndsWith("`n")) { continue }
            $entry = [ordered]@{ id = $id }
            # The raw text. PowerShell itself makes a date of it, and fails for the whole list or swaps day and month.
            $raw = $fix.CimInstanceProperties['InstalledOn']
            $text = ''
            if ($null -ne $raw) { $text = ([string]$raw.Value).Trim() }
            $day = ConvertTo-PvsDay -Text $text
            if ($day) { $entry['installed'] = $day }
            if ($text -match '^[0-9]{1,4}[./-][0-9]{1,2}[./-][0-9]{1,4}$') { $entry['text'] = $text }
            [void]$list.Add($entry)
        }
        return New-PvsAnswer 'ok' $list.ToArray()
    }
    catch { return New-PvsFailure $_ }
}

function Read-PvsLastBoot {
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -Property LastBootUpTime -OperationTimeoutSec $PvsPatience -ErrorAction Stop
        if ($os.LastBootUpTime -isnot [datetime]) { return New-PvsAnswer 'failed' $null 'UnexpectedForm' }
        return New-PvsAnswer 'ok' (ConvertTo-PvsTime $os.LastBootUpTime)
    }
    catch { return New-PvsFailure $_ }
}

function Read-PvsAgentRestart {
    try {
        $due = Get-PvsAgentRestart
        if ($due -isnot [bool]) { return New-PvsAnswer 'failed' $null 'UnexpectedForm' }
        return New-PvsAnswer 'ok' $due
    }
    catch { return New-PvsFailure $_ }
}

function Read-PvsRollups {
    # The monthly updates that the store of Windows knows: version, number of the state, time. Microsoft does
    # not describe these keys. The newest one can only make the answer more careful. A witness for test W5.
    $key = $null
    try {
        $key = Open-PvsKey -Path "$PvsCbs\Packages"
        if ($null -eq $key) { return New-PvsAnswer 'missing' }
        $list = New-Object System.Collections.ArrayList
        foreach ($name in $key.GetSubKeyNames()) {
            if (-not ($name -cmatch '^Package_for_RollupFix~[0-9a-f]{16}~[a-z0-9]{3,5}~~([0-9]{1,5}(\.[0-9]{1,7}){3})$')) { continue }
            $entry = [ordered]@{ version = $Matches[1] }
            $part = @{}
            foreach ($n in 'CurrentState', 'InstallTimeHigh', 'InstallTimeLow') {
                $part[$n] = Read-PvsValue -Path "$PvsCbs\Packages\$name" -Name $n -Form 'number'
                if ($part[$n].state -eq 'refused') { return $part[$n] }
            }
            if ($part['CurrentState'].state -eq 'ok') { $entry['state'] = $part['CurrentState'].value }
            if ($part['InstallTimeHigh'].state -eq 'ok' -and $part['InstallTimeLow'].state -eq 'ok' -and $part['InstallTimeHigh'].value -lt 100000000) {
                $at = [datetime]::FromFileTimeUtc($part['InstallTimeHigh'].value * 4294967296 + $part['InstallTimeLow'].value)
                if ($at.Year -gt 2000 -and $at.Year -lt 2200) { $entry['at'] = ConvertTo-PvsTime $at }
            }
            [void]$list.Add($entry)
        }
        return New-PvsAnswer 'ok' $list.ToArray()
    }
    catch { return New-PvsFailure $_ }
    finally { if ($null -ne $key) { $key.Close() } }
}

function Read-PvsStarted {
    # The build that was started last, as Windows itself wrote it into its System log (event 12). A repaired
    # file that waits on the disk cannot change it. Only four numbers and the time are kept.
    param([System.Collections.IDictionary]$Answers)
    try {
        $query = "*[System[Provider[@Name='Microsoft-Windows-Kernel-General'] and EventID=12]]"
        $found = @(Get-WinEvent -LogName System -FilterXPath $query -MaxEvents 1 -ErrorAction Stop)[0]
        $part = @{}
        foreach ($d in ([xml]$found.ToXml()).GetElementsByTagName('Data')) { $part[$d.GetAttribute('Name')] = $d.InnerText }
        $Answers['update.started_build'] = ConvertTo-PvsForm -Value ('{0}.{1}.{2}.{3}' -f $part['MajorVersion'], $part['MinorVersion'], $part['BuildVersion'], $part['QfeVersion']) -Form $PvsVersion
        $at = [datetime]::MinValue
        $how = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
        if ([datetime]::TryParse([string]$part['StartTime'], [System.Globalization.CultureInfo]::InvariantCulture, $how, [ref]$at) -and $at.Year -gt 2000 -and $at.Year -lt 2200) { $Answers['update.started_at'] = New-PvsAnswer 'ok' (ConvertTo-PvsTime $at) }
        else { $Answers['update.started_at'] = New-PvsAnswer 'failed' $null 'UnexpectedForm' }
    }
    catch {
        $a = New-PvsFailure $_
        if ($a.state -eq 'failed' -and (Test-PvsNothingFound $_)) { $a = New-PvsAnswer 'missing' }
        $Answers['update.started_build'] = $a
        $Answers['update.started_at'] = $a
    }
}

function Read-PvsRun {
    # About this run, so that an answer that is missing can be explained from far away.
    param([System.Collections.IDictionary]$Answers)
    $shell = Get-PvsShell
    $language = '^[a-z]{2,3}(-[A-Z][a-z]{3})?(-([A-Z]{2}|[0-9]{3}))?$'
    $Answers['run.powershell'] = ConvertTo-PvsForm -Value $shell[0] -Form '^[0-9]{1,2}(\.[0-9]{1,5}){1,3}$'
    $Answers['run.language'] = ConvertTo-PvsForm -Value $shell[1] -Form $language
    $Answers['run.dates'] = ConvertTo-PvsForm -Value $shell[2] -Form $language
    try {
        $groups = @(Get-PvsSids)
        $login = 'other'
        if ($groups -contains 'S-1-5-4') { $login = 'interactive' }
        if ($groups -contains 'S-1-5-2') { $login = 'network' }
        if ($groups -contains 'S-1-5-3') { $login = 'batch' }
        if ($groups -contains 'S-1-5-6') { $login = 'service' }
        $Answers['run.login'] = New-PvsAnswer 'ok' $login
        # An administrator whose window was not opened "as administrator"
        $Answers['run.admin_unused'] = New-PvsAnswer 'ok' (@(Get-PvsSids -Unused) -contains 'S-1-5-32-544')
    }
    catch {
        $a = New-PvsFailure $_
        $Answers['run.login'] = $a
        $Answers['run.admin_unused'] = $a
    }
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
        if ($What -eq 'version') { return ConvertTo-PvsForm -Value (Get-PvsFileVersion -Path $Path) -Form $PvsVersion }
        Test-PvsOpen -Path $Path
        return New-PvsAnswer 'ok' $true
    }
    catch { return New-PvsFailure $_ -File }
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
        $a = New-PvsFailure $_ -File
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
        if ($a.state -eq 'failed' -and (Test-PvsNothingFound $_)) {
            # From an ordinary account it can also mean that it may not see the task.
            if ($Account -eq 'standard') { $a = New-PvsAnswer 'failed' $null 'NotListed' } else { $a = New-PvsAnswer 'missing' }
        }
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
    # $Tell gets a word about each group before it is read, so that a person sees where it hangs.
    param([string]$Account, [scriptblock]$Tell = { })
    $a = [ordered]@{}
    & $Tell 'the release, the build and the settings'
    foreach ($id in $PvsValues.Keys) { $v = $PvsValues[$id]; $a[$id] = Read-PvsValue -Path $v[0] -Name $v[1] -Form $v[2] }
    & $Tell 'whether a restart is waiting'
    foreach ($id in $PvsRestart.Keys) { $a[$id] = Read-PvsKey -Path $PvsRestart[$id] }
    $renames = Read-PvsValue -Path "$PvsControl\Session Manager" -Name 'PendingFileRenameOperations' -Form 'number'
    # The value lists files. Only whether it is there is kept.
    if ($renames.state -eq 'missing') { $a['update.file_renames'] = New-PvsAnswer 'ok' $false }
    elseif ($renames.state -eq 'ok' -or $renames['why'] -eq 'UnexpectedForm') { $a['update.file_renames'] = New-PvsAnswer 'ok' $true }
    else { $a['update.file_renames'] = $renames }
    $a['update.rollups'] = Read-PvsRollups
    & $Tell 'the last start'
    Read-PvsStarted -Answers $a
    $a['update.last_boot'] = Read-PvsLastBoot
    $system = Get-PvsPlace 'system'
    $a['update.kernel_file'] = Read-PvsFile -Path "$system\ntoskrnl.exe" -What 'version'
    & $Tell 'services and roles'
    foreach ($id in $PvsServiceNames.Keys) {
        $name = $PvsServiceNames[$id]
        $start = Read-PvsValue -Path "$PvsServices\$name" -Name 'Start' -Form 'number'
        if ($start.state -eq 'ok' -and $start.value -gt 4) { $start = New-PvsAnswer 'failed' $null 'UnexpectedForm' }
        $a["svc.$id.start"] = $start
        $a["svc.$id.running"] = Read-PvsRunning -Service $name -Start $start
    }
    foreach ($id in $PvsRoles.Keys) { $a["role.$id"] = Read-PvsRole -Service $PvsRoles[$id] }
    & $Tell 'open ports'
    $a['net.listeners'] = Read-PvsListeners
    & $Tell 'what this account may open'
    Read-PvsRun -Answers $a
    foreach ($id in $PvsCounts.Keys) { $a[$id] = Read-PvsKey -Path $PvsCounts[$id] -Count }
    $a['secureboot.ca2011_in_dbx'] = Read-PvsOldCertificate
    $a['rights.smb_settings'] = Read-PvsSmbSettings
    $a['rights.iis_config'] = Read-PvsFile -Path "$system\inetsrv\config\applicationHost.config" -What 'open'
    & $Tell 'the SSH server and the files of Provaset'
    $a['ssh.server_file'] = Read-PvsFile -Path "$system\OpenSSH\sshd.exe" -What 'version'
    Read-PvsSshServer -Answers $a
    Read-PvsTask -Answers $a -Account $Account
    $data = Get-PvsPlace 'data'
    $a['guard.program_writable_by_others'] = Read-PvsGuard -Path ((Get-PvsPlace 'programs') + '\Provaset')
    $a['guard.facts_writable_by_others'] = Read-PvsGuard -Path "$data\Provaset\facts.json"
    $a['guard.ssh_config_writable_by_others'] = Read-PvsGuard -Path "$data\ssh\sshd_config"
    $a['guard.ssh_key_writable_by_others'] = Read-PvsGuard -Path "$data\ssh\provaset_authorized_keys"
    # At the very end, because these two wake the update service of Windows. What they start cannot
    # change an answer above.
    & $Tell 'the list of updates. Windows can take some minutes for it'
    $a['update.agent_restart'] = Read-PvsAgentRestart
    $a['update.kb'] = Read-PvsUpdates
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

try {
    $reason = Test-PvsSystem
    if ($reason) { throw $reason }
    $account = Get-PvsAccount
    $through = 'console'
    if ($env:SSH_CONNECTION) { $through = 'ssh' }
    $text = ConvertTo-PvsDocument -Head (New-PvsHead -Recorder 'read-provasetfacts' -Account $account -Through $through) -Answers (Get-PvsAnswers -Account $account)
    if (Find-PvsSecret -Text $text) { throw 'the answers hold something that looks like a secret' }
    '-----BEGIN PROVASET FACTS-----'
    $text.TrimEnd()
    '-----END PROVASET FACTS-----'
    exit 0
}
catch {
    # Only the kind of the error: this output goes over the network.
    '-----PROVASET FAILED ' + $_.Exception.GetType().Name + '-----'
    exit 2
}
