<#
.SYNOPSIS
Records facts about this Windows machine for the tests of Provaset. Changes no setting.

.DESCRIPTION
Read docs/WINDOWS_TESTING.md first. The script
  1. shows what it will read and asks whether to go on,
  2. reads it. It switches nothing on or off, installs nothing and opens no connection to another computer,
  3. takes out addresses, looks for secrets and stops without a file when it finds one,
  4. shows the whole result and asks again,
  5. writes one text file and says in plain words what is in it.

Windows itself notes in its logs that a script ran and that the list of updates was asked for, keeps a cache
file of PowerShell, and may start its update service for a moment. A comparison before and after can find that.

It has run on a Windows 11 that a person uses, and on throwaway machines with Windows Server 2022 and 2025. Whether
it finds each program with its right version was compared for a few programs only: the rest is test W6. When
something does not work it says so and writes nothing.

.PARAMETER Test
The step of docs/WINDOWS_TESTING.md that you are at. It only goes into the file and its name.
W1-own-pc is the step of docs/WINDOWS_OWN_PC.md. There the open ports, the times of the last start and the
programs are read and not kept: the file only says that this account may read them.

.PARAMETER Folder
Where the file goes, on this machine. Without it: the folder that you are in.

.PARAMETER Yes
Does not ask. Needed over SSH without a screen. The result is still shown.

.EXAMPLE
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\Record-Provaset.ps1 -WhatIf
Shows what would be read. Reads nothing and writes nothing.

.EXAMPLE
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\Record-Provaset.ps1 -Test W5-before
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [ValidateSet('W1', 'W1-own-pc', 'W2-password', 'W2-key', 'W3', 'W4', 'W5-before', 'W5-installed', 'W5-restarted', 'W6')]
    [string]$Test = 'W1',
    [string]$Folder = '',
    [switch]$Yes
)

# Commands come from Windows itself. A folder for modules that somebody else may change would give him the rights of this window
$env:PSModulePath = "$PSHOME\Modules"
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

# region PROVASET READER 1.4
# This part stands word for word in Read-ProvasetFacts.ps1 and in Record-Provaset.ps1.
# It only reads. It holds the complete list of what is read: nothing else can be asked for.

$PvsReaderVersion = '1.4'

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
    # Windows Server 2012 R2 and older have only this one of the first three: 6.3
    'os.version_text' = @($PvsNt, 'CurrentVersion', '^[0-9]{1,2}\.[0-9]$')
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

# --- programs beside Windows itself ---------------------------------------------------
# The list of installed programs tells a lot about a person. So only the names of this table leave the machine.
# Every other entry is passed over and not counted. Of an entry two values are read, its name and its version, and
# never the ones beside them, for example how to remove it: such a line can hold a password.
# id in the file = pattern of the name in the list, then a pattern of the name of its key where that is fixed.
# docs/research/platforms/windows-programs.md says where each name was seen. Most were never seen on a real machine.
$PvsMakers = '(Veritas|Symantec|Arctera|Cohesity)'
$PvsOfficeName = '^Microsoft Office( LTSC)? (Basic|Enterprise|Home|Mondo|Personal|Professional|Small Business|Standard|Starter|Student|Ultimate|University)[A-Za-z ]* '
$PvsPrograms = [ordered]@{
    '7-zip'                    = @('^7-Zip [0-9]{1,2}\.[0-9]{2}( (alpha|beta))?( \((x64|arm64|arm|ia64|x64 edition)\))?$', '^7-Zip$')
    'acrobat-9'                = @('^Adobe (Acrobat( Reader)?|Reader) [5-9]([ .]|$)')
    'acrobat-10'               = @('^Adobe (Acrobat( Reader)?|Reader) (X|10)([ .]|$)')
    'acrobat-11'               = @('^Adobe (Acrobat( Reader)?|Reader) (XI|11)([ .]|$)')
    'acrobat-2015'             = @('^Adobe Acrobat( Reader)?( DC)? (\()?2015\b')
    'acrobat-2017'             = @('^Adobe Acrobat( Reader)? 2017\b')
    'acrobat-2020'             = @('^Adobe Acrobat( Reader)? 2020\b')
    'acrobat-2024'             = @('^Adobe Acrobat( Reader)? 2024\b')
    'acrobat'                  = @('^Adobe Acrobat( Reader)?( DC)?( Pro| Standard)?( \(64-bit\)| MUI){0,2}( - [A-Za-z() -]{2,60})?( \(64-bit\))?$')
    'backup-exec-agent'        = @("^$PvsMakers Backup Exec( \(TM\))? Remote Agent for Windows")
    'backup-exec'              = @("^$PvsMakers Backup Exec( \(TM\))?( [0-9]{1,4}(\.[0-9])?)?$")
    'centrestack'              = @('^(Gladinet )?CentreStack( Server)?$')
    'cisco-anyconnect'         = @('^Cisco AnyConnect Secure Mobility Client$|^Cisco Secure Client - AnyConnect VPN$')
    'citrix-session-recording' = @('^Citrix Session Recording( Administration| Server)?$')
    'citrix-storage-zones'     = @('^(Citrix )?(ShareFile )?Storage ?Zones? Controller$')
    'citrix-storefront'        = @('^Citrix (Receiver )?StoreFront$')
    'citrix-workspace-app'     = @('^Citrix (Workspace( app)?|Receiver)( [0-9.]{1,12})?( LTSR)?$', '^CitrixOnlinePluginPackWeb$')
    'firefox-esr'              = @('^Mozilla Firefox ([0-9.]{1,12} )?ESR\b', '^Mozilla Firefox ESR$|^Mozilla Firefox [0-9.]{1,12} ESR ')
    'firefox'                  = @('^Mozilla Firefox( [0-9.]{1,12})?( \((x86|x64|arm64|AArch64) [A-Za-z-]{2,12}\))?$', '^Mozilla Firefox$')
    'flash-player'             = @('^Adobe Flash Player( [0-9]{1,2})?( (ActiveX|Plugin|NPAPI|PPAPI|Internet Explorer))?( \(64 bit\))?$')
    'forticlient-ems'          = @('^FortiClient (E(nterprise|ndpoint) Management Server|EMS)')
    'google-chrome'            = @('^Google Chrome$', '^Google Chrome$')
    'kaseya-vsa'               = @('^Kaseya (Virtual System Administrator|Server|VSA)$')
    'magicinfo-server'         = @('^(Samsung )?MagicINFO( Premium| 9)? Server')
    'mdaemon'                  = @('^MDaemon( (Email|Messaging) Server)?$')
    'microsoft-edge'           = @('^Microsoft Edge$')
    'mivoice-connect'          = @('^(Mitel (MiVoice )?Connect|ShoreTel) Server$')
    'moveit-transfer'          = @('^((Ipswitch|Progress) )?MOVEit (DMZ|Transfer)$')
    'notepad-plus-plus'        = @('^Notepad\+\+( \((32|64)-bit( x64| x86| ARM)?\)| \(ARM 64-bit\))?$', '^Notepad\+\+$')
    'office-xp'                = @('^Microsoft Office XP\b')
    'office-2003'              = @($PvsOfficeName + '2003$')
    'office-2007'              = @($PvsOfficeName + '2007( - [a-z-]{2,12})?$')
    'office-2010'              = @($PvsOfficeName + '2010( - [a-z-]{2,12})?$')
    'office-2013'              = @($PvsOfficeName + '2013( - [a-z-]{2,12})?$')
    'office-2016'              = @($PvsOfficeName + '2016( - [a-z-]{2,12})?$')
    'office-2019'              = @($PvsOfficeName + '2019( - [a-z-]{2,12})?$')
    'office-2021'              = @($PvsOfficeName + '2021( - [a-z-]{2,12})?$')
    'output-messenger'         = @('^Output Messenger( Server)?$')
    'plex-media-server'        = @('^Plex Media Server( \(x64\))?$')
    'prtg'                     = @('^PRTG Network Monitor')
    'qlik-sense'               = @('^Qlik Sense( Enterprise)?( (February|May|August|November) 20[0-9]{2})?( Patch [0-9]{1,2})?$')
    'screenconnect-client'     = @('^(ScreenConnect|ConnectWise Control) Client \([0-9a-f]{16}\)$')
    'screenconnect'            = @('^(ScreenConnect|ConnectWise Control)( Server)?$')
    'serv-u'                   = @('^(SolarWinds )?Serv-U( File Server| MFT Server| [0-9.]{1,12})?$')
    'silverlight'              = @('^Microsoft Silverlight$')
    'smartermail'              = @('^SmarterMail( [0-9.x]{1,16})?$')
    'sonicwall-email-security' = @('^SonicWall Email Security( [0-9.]{1,12})?$')
    'teamviewer'               = @('^TeamViewer( [0-9]{1,2})?( Host)?$')
    'telerik-report-server'    = @('^(Progress )?Telerik Report Server\b')
    'triofox'                  = @('^(Gladinet )?Triofox( Server)?$')
    'trueconf-server'          = @('^TrueConf Server\b')
    'trueconf-client'          = @('^TrueConf( Client)?( [0-9.]{1,12})?$')
    'veeam-backup-replication' = @('^Veeam Backup & Replication( Server)?$')
    'veeam-spc'                = @('^Veeam Service Provider Console( Server)?$')
    'vmware-workstation'       = @('^VMware (Workstation( Pro| Player)?|Player)$')
    'whatsup-gold'             = @('^((Ipswitch|Progress) )?WhatsUp Gold( v?[0-9.]{1,12})?$')
    'wing-ftp-server'          = @('^Wing FTP Server( [0-9.]{1,12})?$')
    'winrar'                   = @('^WinRAR( [0-9.]{1,8}| archiver)?( beta [0-9]{1,2})?( \((32|64)-bit\))?$', '^WinRAR archiver$')
    'wps-office'               = @('^WPS Office( \([0-9.]{1,20}\))?$', '^Kingsoft Office$')
    'ws-ftp-server'            = @('^((Ipswitch|Progress) )?WS_FTP Server( [0-9.]{1,12})?$')
}
$PvsProgramVersion = '^[0-9]{1,8}(\.[0-9]{1,8}){0,5}$'
$PvsUninstall = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
$PvsUninstall32 = 'SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
# A list of programs with more entries than this is not read, and everything about programs ends after so many minutes.
$PvsMostEntries = 10000
$PvsMinutes = 10
# Nothing new is begun after so many minutes. One question that hangs in Windows itself is not ended by it: the task has a limit of its own.
$PvsMinutesAll = 15
# A name of a program is compared with each pattern for one second at most. An ordinary user can write any name into his own list.
$PvsPatternPatience = [TimeSpan]::FromSeconds(1)
# Text files with more bytes than this are not read. Whoever may write one could otherwise take the memory of the machine.
$PvsMostText = 1MB
$PvsMostWebSettings = 8MB

# Where a program wrote down its folder: key, value, and the file in that folder whose version is read. The folder stays
# in memory. Both views of the registry are asked, of the first file that is there the version counts.
$PvsOffice16 = 'SOFTWARE\Microsoft\Office\16.0'
$PvsProgramFiles = [ordered]@{
    # github.com/microsoft/CSS-Exchange, Shared/Get-ExSetupFileVersionInfo.ps1. learn.microsoft.com/exchange/new-features/build-numbers-and-release-dates
    'programs.exchange'           = @('SOFTWARE\Microsoft\ExchangeServer\v15\Setup', 'MsiInstallPath', @('Bin\ExSetup.exe'))
    # Not checked: that this value names the folder of each program, and that these files carry the number of the update
    'programs.office_access'      = @("$PvsOffice16\Access\InstallRoot", 'Path', @('MSACCESS.EXE'))
    'programs.office_excel'       = @("$PvsOffice16\Excel\InstallRoot", 'Path', @('EXCEL.EXE'))
    'programs.office_onenote'     = @("$PvsOffice16\OneNote\InstallRoot", 'Path', @('ONENOTE.EXE'))
    'programs.office_outlook'     = @("$PvsOffice16\Outlook\InstallRoot", 'Path', @('OUTLOOK.EXE'))
    'programs.office_powerpoint'  = @("$PvsOffice16\PowerPoint\InstallRoot", 'Path', @('PPCORE.DLL', 'POWERPNT.EXE'))
    'programs.office_project'     = @("$PvsOffice16\MS Project\InstallRoot", 'Path', @('WINPROJ.EXE'))
    'programs.office_publisher'   = @("$PvsOffice16\Publisher\InstallRoot", 'Path', @('MSPUB.EXE'))
    'programs.office_visio'       = @("$PvsOffice16\Visio\InstallRoot", 'Path', @('VISIO.EXE'))
    'programs.office_word'        = @("$PvsOffice16\Word\InstallRoot", 'Path', @('WWLIB.DLL', 'WINWORD.EXE'))
}

# Single values that name a version
$PvsProgramValues = [ordered]@{
    # learn.microsoft.com/microsoft-365-apps/updates/microsoft-guidance-on-office-build-install. Never VersionToReport beside it
    'programs.office_c2r'         = @('SOFTWARE\Microsoft\Office\ClickToRun\Inventory\Office\16.0', 'OfficePackageVersion', $PvsVersion)
    # learn.microsoft.com/dotnet/framework/install/how-to-determine-which-versions-are-installed
    'programs.net_framework_35'   = @('SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5', 'Install', 'number')
    # files.trendmicro.com/documentation/readme/Apex%20One/2020/apex_one_2019_win_p_b12902_EN_patch_service_pack_Readme.html
    'programs.apex_one'           = @('SOFTWARE\Wow6432Node\TrendMicro\OfficeScan\service\Information', 'Server_Build', 'number or text')
    # Not checked
    'programs.internet_explorer'  = @('SOFTWARE\Microsoft\Internet Explorer', 'svcVersion', $PvsVersion)
}

# --- the places where the machine is touched ------------------------------------------

function Open-PvsKey {
    param([string]$Path, [switch]$Users)
    # The 64 bit view, also when a 32 bit program runs this. $false: for reading only.
    $hive = [Microsoft.Win32.RegistryHive]::LocalMachine
    if ($Users) { $hive = [Microsoft.Win32.RegistryHive]::Users }
    $root = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive, [Microsoft.Win32.RegistryView]::Registry64)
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
        'windows' { return [Environment]::GetFolderPath([Environment+SpecialFolder]::Windows) }
        'system32' { return [Environment]::GetFolderPath([Environment+SpecialFolder]::SystemX86) } # the one for 32 bit programs
        'shared' { return [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonProgramFiles) }
        'shared32' { return [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonProgramFilesX86) }
    }
}

function Test-PvsLocalDisk {
    # Only the kind of the drive is asked. Nothing on it is opened.
    param([string]$Root)
    return [string](New-Object System.IO.DriveInfo($Root)).DriveType -eq 'Fixed'
}

function Get-PvsFolderNames {
    # The names of the folders in a folder, or of its files, and nothing deeper. None when it is not there.
    param([string]$Path, [switch]$Files)
    try {
        $dir = New-Object System.IO.DirectoryInfo($Path)
        if ($Files) { return @($dir.GetFiles() | Select-Object -First 1000 | ForEach-Object { $_.Name }) }
        return @($dir.GetDirectories() | Select-Object -First 1000 | ForEach-Object { $_.Name })
    }
    catch [System.IO.DirectoryNotFoundException] { return @() }
}

function Get-PvsFileDescription {
    param([string]$Path)
    return [string][System.Diagnostics.FileVersionInfo]::GetVersionInfo($Path).FileDescription
}

function Get-PvsLines {
    # At most so many bytes are read, whatever the length of the file says: it can grow while it is read.
    param([string]$Path, [int]$Most = $PvsMostText)
    $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try {
        if ($stream.Length -gt $Most) { throw (New-Object System.IO.InvalidDataException) }
        $bytes = New-Object byte[] ($Most + 1)
        $have = 0
        while ($have -le $Most -and ($n = $stream.Read($bytes, $have, $Most + 1 - $have)) -gt 0) { $have += $n }
        if ($have -gt $Most) { throw (New-Object System.IO.InvalidDataException) }
        $letters = [System.Text.Encoding]::UTF8
        if ($have -ge 2 -and $bytes[0] -eq 255 -and $bytes[1] -eq 254) { $letters = [System.Text.Encoding]::Unicode }
        $text = $letters.GetString($bytes, 0, $have).TrimStart([char]0xFEFF).TrimEnd([char]10, [char]13)
        return @($text.Split([char]10) | ForEach-Object { $_.TrimEnd([char]13) })
    }
    finally { $stream.Close() }
}

function Set-PvsPriority {
    # The work of the machine goes first. Only the priority of this process, and '' gives back what it was before.
    param([string]$To)
    try {
        $me = [System.Diagnostics.Process]::GetCurrentProcess()
        $before = [string]$me.PriorityClass
        if ($To) { $me.PriorityClass = $To }
        return $before
    }
    catch { return '' }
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
        if ($e -is [System.IO.InvalidDataException]) { return New-PvsAnswer 'failed' $null 'TooLarge' }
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
    param([string]$Path, [string]$Name, [string]$Form, [switch]$Users)
    $key = $null
    try {
        $key = Open-PvsKey -Path $Path -Users:$Users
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
    # Whether somebody who is no administrator may change one of these files and folders. When the first one is not there,
    # there is nothing to say. Each of the others is looked at when it is there: a file can have rights of its own.
    param([string[]]$Path)
    # SYSTEM, Administrators, TrustedInstaller, and the place holder for the owner
    $trusted = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464', 'S-1-3-0')
    $sid = [System.Security.Principal.SecurityIdentifier]
    # write, append, delete below, delete, change rights, take ownership, everything, write in general
    $write = 0x2 -bor 0x4 -bor 0x40 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
    $unread = $null
    foreach ($p in $Path) {
        try {
            $acl = Get-Acl -LiteralPath $p -ErrorAction Stop
            if ($acl.GetOwner($sid).Value -notin $trusted) { return New-PvsAnswer 'ok' $true }
            foreach ($rule in $acl.GetAccessRules($true, $true, $sid)) {
                if ([string]$rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $trusted -and (([int]$rule.FileSystemRights) -band $write) -ne 0) { return New-PvsAnswer 'ok' $true }
            }
        }
        catch {
            if ($_.Exception -isnot [System.Management.Automation.ItemNotFoundException]) { $unread = New-PvsFailure $_ }
            elseif ($p -eq $Path[0]) { return New-PvsAnswer 'missing' }
        }
    }
    if ($null -ne $unread) { return $unread }
    return New-PvsAnswer 'ok' $false
}

# --- programs beside Windows itself ---------------------------------------------------

function Test-PvsLate {
    # Whether the time for questions about programs is over
    return [datetime]::UtcNow -gt $script:PvsUntil
}

function Test-PvsOver {
    # Whether the time for everything is over
    return [datetime]::UtcNow -gt $script:PvsEnd
}

function Test-PvsNoAnswer {
    # A value that is there and has another form than expected is an answer about one entry. Anything else says that
    # the entry could not be read.
    param($Answer)
    return $Answer.state -eq 'refused' -or ($Answer.state -eq 'failed' -and $Answer['why'] -ne 'UnexpectedForm')
}

$script:PvsExpressions = @{}

function Get-PvsExpression {
    # A pattern with a limit of time. "-match" has none.
    param([string]$Pattern)
    if (-not $script:PvsExpressions.ContainsKey($Pattern)) {
        $options = [System.Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant'
        $script:PvsExpressions[$Pattern] = New-Object System.Text.RegularExpressions.Regex($Pattern, $options, $PvsPatternPatience)
    }
    return $script:PvsExpressions[$Pattern]
}

function Find-PvsProgram {
    # The id of a program of the table, or nothing. An error when a pattern takes too long: nobody knows then what it is.
    param([string]$Title, [string]$Key)
    foreach ($id in $PvsPrograms.Keys) {
        $pattern = @($PvsPrograms[$id])
        if ($Title -and (Get-PvsExpression $pattern[0]).IsMatch($Title)) { return $id }
        if ($pattern.Count -gt 1 -and (Get-PvsExpression $pattern[1]).IsMatch($Key)) { return $id }
    }
    return ''
}

function Read-PvsUninstall {
    # One list of installed programs: the ones of the table with their version, and how many entries could not be read.
    param([string]$Path, [switch]$Users)
    $key = $null
    try {
        $key = Open-PvsKey -Path $Path -Users:$Users
        if ($null -eq $key) { return New-PvsAnswer 'missing' }
        $names = @($key.GetSubKeyNames())
        if ($names.Count -gt $PvsMostEntries) { return New-PvsAnswer 'failed' $null 'TooMany' }
        $list = New-Object System.Collections.ArrayList
        $seen = @{}
        $unread = 0
        foreach ($name in $names) {
            if (Test-PvsLate) { return New-PvsAnswer 'failed' $null 'TooLong' }
            $title = Read-PvsValue -Path "$Path\$name" -Name 'DisplayName' -Form '^.{1,256}$' -Users:$Users
            if (Test-PvsNoAnswer $title) { $unread++; continue }
            $text = ''
            if ($title.state -eq 'ok') { $text = $title.value.Trim() }
            $id = ''
            try { $id = Find-PvsProgram -Title $text -Key $name } catch { $unread++; continue }
            if (-not $id) { continue }
            $version = Read-PvsValue -Path "$Path\$name" -Name 'DisplayVersion' -Form $PvsProgramVersion -Users:$Users
            $entry = [ordered]@{ program = $id }
            if ($version.state -eq 'ok') { $entry['version'] = $version.value }
            elseif ($version.state -eq 'missing') { $entry['why'] = 'NoVersion' }
            else { $entry['why'] = $version['why'] }
            $sign = [string]::Join(' ', @($entry.Values))
            if (-not $seen.ContainsKey($sign)) { $seen[$sign] = $true; [void]$list.Add($entry) }
        }
        return New-PvsAnswer 'ok' ([ordered]@{ programs = $list.ToArray(); unread = $unread })
    }
    catch { return New-PvsFailure $_ }
    finally { if ($null -ne $key) { $key.Close() } }
}

function Get-PvsScanAccount {
    # The number of the account that Prepare-ProvasetTarget.ps1 made, known by its description, or ''. The number stays in memory
    try {
        $u = @(Get-CimInstance -ClassName Win32_UserAccount -Filter "LocalAccount=TRUE AND Name='provaset'" -Property SID, Description -OperationTimeoutSec $PvsPatience -ErrorAction Stop)
        if ($u.Count -eq 1 -and [string]$u[0].Description -ceq 'Provaset scan account, made by its set-up') { return [string]$u[0].SID }
    }
    catch { return '' }
    return ''
}

function Read-PvsUserPrograms {
    # Programs that somebody installed for himself. Windows shows the lists of the people who are signed in, and an
    # ordinary account sees only its own. The others are counted. No number of an account leaves this function.
    $people = '^S-1-(5-21|12-1)-[0-9-]{5,80}$'
    $all = $null
    $known = $null
    try {
        $all = Open-PvsKey -Path '' -Users
        if ($null -eq $all) { return New-PvsAnswer 'failed' $null 'NoUsers' }
        $here = @($all.GetSubKeyNames() | Where-Object { $_ -match $people })
        $list = New-Object System.Collections.ArrayList
        $unread = 0
        $seen = @{}
        foreach ($sid in $here) {
            foreach ($path in $PvsUninstall, $PvsUninstall32) {
                $a = Read-PvsUninstall -Path "$sid\$path" -Users
                if ($a.state -eq 'missing') { continue }
                if ($a.state -ne 'ok') { $unread++; break }
                $unread += [int]($a.value.unread -gt 0)
                foreach ($entry in $a.value.programs) {
                    $sign = [string]::Join(' ', @($entry.Values))
                    if (-not $seen.ContainsKey($sign)) { $seen[$sign] = $true; [void]$list.Add($entry) }
                }
            }
        }
        $known = Open-PvsKey -Path "$PvsNt\ProfileList"
        if ($null -eq $known) { return New-PvsAnswer 'failed' $null 'NoProfileList' }
        $gone = @($known.GetSubKeyNames() | Where-Object { $_ -match $people -and $here -notcontains $_ })
        # The scan account gets an entry here at its first login. It is no person, and it can install nothing
        if ($gone.Count -gt 0) { $ours = Get-PvsScanAccount; $gone = @($gone | Where-Object { $_ -ne $ours }) }
        $away = $gone.Count
        return New-PvsAnswer 'ok' ([ordered]@{ programs = $list.ToArray(); unread = $unread; away = $away })
    }
    catch { return New-PvsFailure $_ }
    finally {
        if ($null -ne $all) { $all.Close() }
        if ($null -ne $known) { $known.Close() }
    }
}

function Get-PvsFolder {
    # A folder on a disk of this machine, from a value that a program wrote. '' for anything else: a folder on another
    # computer is never opened.
    param($Answer)
    if ($Answer.state -ne 'ok') { return '' }
    if (-not (Test-PvsLocalDisk -Root $Answer.value.Substring(0, 3))) { return '' }
    return $Answer.value.TrimEnd('\')
}

$PvsFolderForm = '^[A-Za-z]:\\[^"<>|*?]{0,200}$'

function Read-PvsProgramFile {
    param([string]$Path, [string]$Name, [string[]]$File)
    $last = New-PvsAnswer 'missing'
    foreach ($view in $Path, ($Path -replace '^SOFTWARE\\', 'SOFTWARE\Wow6432Node\')) {
        $value = Read-PvsValue -Path $view -Name $Name -Form $PvsFolderForm
        if ($value.state -eq 'missing') { continue }
        if ($value.state -ne 'ok') { $last = $value; continue }
        # Office that updates itself has its programs here. It is asked in another way
        if ($value.value -match '\\root\\Office[0-9]{2}\\?$') { continue }
        $folder = Get-PvsFolder $value
        if (-not $folder) { $last = New-PvsAnswer 'failed' $null 'NotOnThisMachine'; continue }
        foreach ($f in $File) {
            $a = Read-PvsFile -Path "$folder\$f" -What 'version'
            if ($a.state -eq 'ok') { return $a }
            # The program is written down and its file is not there: that is no "not installed"
            if ($a.state -eq 'missing') { if ($last.state -eq 'missing') { $last = New-PvsAnswer 'failed' $null 'NoFile' } } else { $last = $a }
        }
    }
    return $last
}

function Read-PvsOfficeKinds {
    # Which kind of Office updates itself here. Closed words are made of the names of Microsoft.
    $a = Read-PvsValue -Path 'SOFTWARE\Microsoft\Office\ClickToRun\Inventory\Office\16.0' -Name 'OfficeProductReleaseIds' -Form '^[A-Za-z0-9]{1,40}(,[A-Za-z0-9]{1,40}){0,20}$'
    if ($a.state -ne 'ok') { return $a }
    $kinds = foreach ($id in $a.value.Split(',')) {
        if ($id -match '^(O365|M365)') { 'subscription' }
        elseif ($id -match '(2019|2021|2024)(Volume|Retail)$') { $Matches[2].ToLowerInvariant() + '-' + $Matches[1] }
        elseif ($id -match '(Volume|Retail)$') { $Matches[1].ToLowerInvariant() + '-2016' }
        else { 'other' }
    }
    return New-PvsAnswer 'ok' @($kinds | Sort-Object -Unique)
}

function Read-PvsSqlServer {
    # Each instance: the line of versions from its id (learn.microsoft.com, "file locations for default and named
    # instances"), and the version of sqlservr.exe. Its name can hold the name of a person and is not kept.
    # SQLBinRoot stands in a sample of Microsoft: learn.microsoft.com/archive/blogs/sqltips/getting-sql-server-registry-
    # settings-via-sqlclr-table-valued-user-defined-function
    $list = New-Object System.Collections.ArrayList
    $worst = $null
    $n = 0
    foreach ($base in 'SOFTWARE\Microsoft\Microsoft SQL Server', 'SOFTWARE\Wow6432Node\Microsoft\Microsoft SQL Server') {
        $key = $null
        try {
            $key = Open-PvsKey -Path "$base\Instance Names\SQL"
            if ($null -eq $key) { continue }
            foreach ($name in @($key.GetValueNames() | Sort-Object)) {
                $n++
                $entry = [ordered]@{ instance = $n }
                $id = [string]$key.GetValue($name, '')
                if ($id -match '^MSSQL([0-9]{1,2})(_[0-9]{1,2})?\.[A-Za-z0-9_$#]{1,30}$') {
                    $entry['line'] = 'MSSQL' + $Matches[1]
                    $a = Read-PvsProgramFile -Path "$base\$id\Setup" -Name 'SQLBinRoot' -File 'sqlservr.exe'
                }
                else { $a = New-PvsAnswer 'failed' $null 'UnexpectedForm' }
                if ($a.state -eq 'ok') { $entry['version'] = $a.value }
                elseif ($a.state -eq 'missing') { $entry['why'] = 'NoFolder' }
                else { $entry['why'] = $a['why'] }
                [void]$list.Add($entry)
            }
        }
        catch { $worst = New-PvsFailure $_ }
        finally { if ($null -ne $key) { $key.Close() } }
    }
    if ($null -ne $worst) { return $worst }
    if ($n -eq 0) { return New-PvsAnswer 'missing' }
    return New-PvsAnswer 'ok' $list.ToArray()
}

function Read-PvsSharePoint {
    # The file and the two values that the maker's own SharePointDsc reads (github.com/dsccommunity/SharePointDsc,
    # SharePointDsc.Util.psm1 and MSFT_SPConfigWizard.psm1). Not checked: that this file carries the number of every update
    param([System.Collections.IDictionary]$Answers)
    $file = Read-PvsFile -Path ((Get-PvsPlace 'shared') + '\microsoft shared\Web Server Extensions\16\ISAPI\Microsoft.SharePoint.dll') -What 'version'
    $Answers['programs.sharepoint'] = $file
    $wss = 'SOFTWARE\Microsoft\Shared Tools\Web Server Extensions\16.0\WSS'
    $type = Read-PvsValue -Path $wss -Name 'SetupType' -Form '^[A-Za-z0-9_]{1,40}$'
    $language = Read-PvsValue -Path $wss -Name 'LanguagePackInstalled' -Form 'number'
    if ($file.state -eq 'missing') { $a = New-PvsAnswer 'missing' }
    elseif ($type.state -ne 'ok') { $a = New-PvsAnswer 'failed' $null 'NoSetupType'; if ($type.state -ne 'missing') { $a = $type } }
    else { $a = New-PvsAnswer 'ok' ($type.value -eq 'B2B_UPGRADE' -or ($language.state -eq 'ok' -and $language.value -eq 1)) }
    $Answers['programs.sharepoint_wizard_due'] = $a
}

function Read-PvsDefender {
    # learn.microsoft.com/powershell/module/defender/get-mpcomputerstatus
    try {
        $s = Get-MpComputerStatus -ErrorAction Stop
        $value = [ordered]@{}
        foreach ($pair in @('engine', [string]$s.AMEngineVersion), @('platform', [string]$s.AMProductVersion)) {
            if ($pair[1] -match $PvsVersion -and $pair[1] -ne '0.0.0.0') { $value[$pair[0]] = $pair[1] }
        }
        $value['on'] = [bool]$s.AMServiceEnabled
        return New-PvsAnswer 'ok' $value
    }
    catch {
        # A Windows without Defender does not have the command
        if ($_.Exception -is [System.Management.Automation.CommandNotFoundException]) { return New-PvsAnswer 'missing' }
        return New-PvsFailure $_
    }
}

function Read-PvsDotnet {
    # The runtimes of .NET are folders that have their version as a name:
    # learn.microsoft.com/dotnet/core/install/how-to-detect-installed-versions. Their place stands in the 32 bit view of the
    # registry: github.com/dotnet/designs, accepted/2020/install-locations.md. A program that brings its own .NET is not found.
    try {
        $roots = @{}
        foreach ($arch in 'x64', 'x86', 'arm64') {
            foreach ($view in 'SOFTWARE\Wow6432Node\dotnet', 'SOFTWARE\dotnet') {
                $a = Read-PvsValue -Path "$view\Setup\InstalledVersions\$arch" -Name 'InstallLocation' -Form $PvsFolderForm
                if ($a.state -eq 'ok') { $folder = Get-PvsFolder $a; if ($folder) { $roots[$folder.ToLowerInvariant()] = $folder } }
                elseif ($a.state -ne 'missing') { return $a }
            }
        }
        $usual = (Get-PvsPlace 'programs') + '\dotnet'
        if (-not $roots.ContainsKey($usual.ToLowerInvariant())) { $roots[$usual.ToLowerInvariant()] = $usual }
        $versions = @{}
        $odd = 0
        foreach ($folder in $roots.Values) {
            foreach ($kind in 'Microsoft.NETCore.App', 'Microsoft.AspNetCore.App', 'Microsoft.WindowsDesktop.App') {
                foreach ($name in @(Get-PvsFolderNames -Path "$folder\shared\$kind")) {
                    if ($name -cmatch '^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,5}$') { $versions[$name] = $true } else { $odd++ }
                }
            }
        }
        if ($versions.Count -eq 0 -and $odd -eq 0) { return New-PvsAnswer 'missing' }
        return New-PvsAnswer 'ok' ([ordered]@{ versions = @($versions.Keys | Sort-Object); unread = $odd })
    }
    catch { return New-PvsFailure $_ }
}

function Read-PvsVisualStudio {
    # learn.microsoft.com/visualstudio/install/tools-for-managing-visual-studio-instances. The class is there when the
    # detector of Visual Studio is. Not checked: the form of the version
    try {
        $versions = @(Get-CimInstance -ClassName MSFT_VSInstance -Namespace 'root/cimv2/vs' -Property Version -OperationTimeoutSec $PvsPatience -ErrorAction Stop | ForEach-Object { [string]$_.Version })
        return New-PvsAnswer 'ok' @($versions | Where-Object { $_ -match $PvsProgramVersion } | Sort-Object -Unique)
    }
    catch {
        # Without Visual Studio the place itself is not there: WBEM_E_INVALID_NAMESPACE, seen on a real Windows 11
        $a = New-PvsFailure $_
        if ($a.state -eq 'failed' -and ((Test-PvsNothingFound $_) -or $a['why'] -match '\.0x8004100e$')) { return New-PvsAnswer 'missing' }
        return $a
    }
}

function Read-PvsTelerik {
    # Telerik.Web.UI.dll in the folder "bin" of every web application that the web server names. A patched file of an old
    # version keeps its number and says "Telerik.Web.UI.Patch" in its description: www.telerik.com/products/aspnet-ajax/
    # documentation/knowledge-base/asyncupload-unrestricted-file-upload. The settings of the web server hold passwords:
    # only the folders are taken from them, and they stay in memory. An application is a number, in the order of that file.
    try {
        $config = (Get-PvsPlace 'system') + '\inetsrv\config\applicationHost.config'
        try { $text = [string]::Join("`n", @(Get-PvsLines -Path $config -Most $PvsMostWebSettings)) } catch { return New-PvsFailure $_ -File }
        $xml = New-Object System.Xml.XmlDocument
        $xml.XmlResolver = $null
        $xml.LoadXml($text)
        $list = New-Object System.Collections.ArrayList
        $n = 0
        $unread = 0
        foreach ($node in $xml.SelectNodes('//sites/site/application/virtualDirectory')) {
            $n++
            if (Test-PvsLate) { return New-PvsAnswer 'failed' $null 'TooLong' }
            $path = [Environment]::ExpandEnvironmentVariables($node.GetAttribute('physicalPath'))
            $folder = Get-PvsFolder (ConvertTo-PvsForm -Value $path -Form $PvsFolderForm)
            if (-not $folder) { $unread++; continue }
            $a = Read-PvsFile -Path "$folder\bin\Telerik.Web.UI.dll" -What 'version'
            if ($a.state -eq 'missing') { continue }
            $entry = [ordered]@{ application = $n }
            if ($a.state -eq 'ok') { $entry['version'] = $a.value; $entry['patched'] = (Get-PvsFileDescription -Path "$folder\bin\Telerik.Web.UI.dll") -match 'Patch' }
            else { $entry['why'] = $a['why'] }
            [void]$list.Add($entry)
        }
        return New-PvsAnswer 'ok' ([ordered]@{ applications = $list.ToArray(); unread = $unread })
    }
    catch { return New-PvsFailure $_ }
}

function Read-PvsAppInstaller {
    # The app "App Installer" of the account that runs this: learn.microsoft.com/powershell/module/appx/get-appxpackage
    try {
        $versions = @(Get-AppxPackage -Name 'Microsoft.DesktopAppInstaller' -ErrorAction Stop | ForEach-Object { [string]$_.Version } | Where-Object { $_ -match $PvsVersion } | Sort-Object -Unique)
        if ($versions.Count -eq 0) { return New-PvsAnswer 'missing' }
        return New-PvsAnswer 'ok' $versions
    }
    catch {
        if ($_.Exception -is [System.Management.Automation.CommandNotFoundException]) { return New-PvsAnswer 'missing' }
        return New-PvsFailure $_
    }
}

function Read-PvsBackupAgent {
    # beremote.exe, where its service says that it lies. Not checked: the name of the service
    $a = Read-PvsValue -Path "$PvsServices\BackupExecAgentAccelerator" -Name 'ImagePath' -Form '^"?[A-Za-z]:\\[^"<>|*?]{1,200}\\beremote\.exe("| |$)'
    if ($a.state -ne 'ok') { return $a }
    $path = $a.value.TrimStart('"')
    $folder = Get-PvsFolder (New-PvsAnswer 'ok' $path.Substring(0, $path.ToLowerInvariant().IndexOf('\beremote.exe')))
    if (-not $folder) { return New-PvsAnswer 'failed' $null 'NotOnThisMachine' }
    $a = Read-PvsFile -Path "$folder\beremote.exe" -What 'version'
    if ($a.state -eq 'missing') { return New-PvsAnswer 'failed' $null 'NoFile' }
    return $a
}

function Read-PvsFirstFile {
    # The version of the first of some files, 'missing' when none of them is there
    param([string[]]$Path)
    $doubt = New-PvsAnswer 'missing'
    foreach ($p in $Path) {
        $a = Read-PvsFile -Path $p -What 'version'
        if ($a.state -eq 'ok') { return $a }
        if ($a.state -ne 'missing') { $doubt = $a }
    }
    return $doubt
}

function Read-PvsFlashFiles {
    # A copy without an entry in the list of programs. Not checked: the names of the files
    try {
        foreach ($folder in (Get-PvsPlace 'system'), (Get-PvsPlace 'system32')) {
            foreach ($name in @(Get-PvsFolderNames -Path "$folder\Macromed\Flash" -Files)) {
                if ($name -match '^(Flash.{0,40}\.ocx|NPSWF.{0,40}\.dll|pepflashplayer.{0,40}\.dll)$') { return New-PvsAnswer 'ok' $true }
            }
        }
        return New-PvsAnswer 'ok' $false
    }
    catch { return New-PvsFailure $_ }
}

function Read-PvsPrograms {
    param([System.Collections.IDictionary]$Answers)
    $script:PvsUntil = [datetime]::UtcNow.AddMinutes($PvsMinutes)
    if ($script:PvsUntil -gt $script:PvsEnd) { $script:PvsUntil = $script:PvsEnd }
    $Answers['programs.list_64'] = Read-PvsUninstall -Path $PvsUninstall
    $Answers['programs.list_32'] = Read-PvsUninstall -Path $PvsUninstall32
    $Answers['programs.list_users'] = Read-PvsUserPrograms
    foreach ($id in $PvsProgramValues.Keys) { $v = $PvsProgramValues[$id]; $Answers[$id] = Read-PvsValue -Path $v[0] -Name $v[1] -Form $v[2] }
    foreach ($id in $PvsProgramFiles.Keys) { $v = $PvsProgramFiles[$id]; $Answers[$id] = Read-PvsProgramFile -Path $v[0] -Name $v[1] -File $v[2] }
    $Answers['programs.office_c2r_kinds'] = Read-PvsOfficeKinds
    $Answers['programs.sql_server'] = Read-PvsSqlServer
    Read-PvsSharePoint -Answers $Answers
    $Answers['programs.defender'] = Read-PvsDefender
    $Answers['programs.dotnet'] = Read-PvsDotnet
    $Answers['programs.visual_studio'] = Read-PvsVisualStudio
    $Answers['programs.telerik_ui'] = Read-PvsTelerik
    $Answers['programs.app_installer'] = Read-PvsAppInstaller
    $Answers['programs.backup_exec_agent'] = Read-PvsBackupAgent
    $Answers['programs.flash_files'] = Read-PvsFlashFiles
    # learn.microsoft.com and support.microsoft.com name the file of the old equation editor of Office
    $Answers['programs.equation_editor'] = Read-PvsFirstFile @('shared', 'shared32' | ForEach-Object { (Get-PvsPlace $_) + '\Microsoft Shared\EQUATION\EQNEDT32.EXE' })
    # CVE-2015-2291 names IQVW32.sys and IQVW64.sys. Not checked: the folder, and the names with an e
    $drivers = (Get-PvsPlace 'system') + '\drivers'
    $Answers['programs.driver_iqvw64'] = Read-PvsFirstFile @('iqvw64e.sys', 'iqvw64.sys', 'iqvw32e.sys', 'iqvw32.sys' | ForEach-Object { "$drivers\$_" })
    # Dell names two folders. The second one is below the folder of each person and is not looked at:
    # www.dell.com/support/kbdoc/en-us/000186019
    $Answers['programs.driver_dbutil'] = Read-PvsFirstFile @(((Get-PvsPlace 'windows') + '\Temp\dbutil_2_3.sys'), "$drivers\dbutil_2_3.sys")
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
    $script:PvsEnd = [datetime]::UtcNow.AddMinutes($PvsMinutesAll)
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
    $own = (Get-PvsPlace 'programs') + '\Provaset'
    $a['guard.program_writable_by_others'] = Read-PvsGuard -Path $own, "$own\Save-ProvasetFacts.ps1", "$own\Read-ProvasetFacts.ps1", "$own\Send-ProvasetFacts.ps1"
    $a['guard.facts_writable_by_others'] = Read-PvsGuard -Path "$data\Provaset", "$data\Provaset\facts.json", "$data\Provaset\facts.new", "$data\Provaset\facts.error"
    $a['guard.ssh_config_writable_by_others'] = Read-PvsGuard -Path "$data\ssh\sshd_config", "$data\ssh"
    $a['guard.ssh_key_writable_by_others'] = Read-PvsGuard -Path "$data\ssh\provaset_authorized_keys", "$data\ssh"
    & $Tell 'programs that are often attacked, and their versions'
    Read-PvsPrograms -Answers $a
    # At the very end, because these two wake the update service of Windows. What they start cannot
    # change an answer above.
    & $Tell 'the list of updates. Windows can take some minutes for it'
    if (Test-PvsOver) { $a['update.agent_restart'] = New-PvsAnswer 'failed' $null 'TooLong' } else { $a['update.agent_restart'] = Read-PvsAgentRestart }
    if (Test-PvsOver) { $a['update.kb'] = New-PvsAnswer 'failed' $null 'TooLong' } else { $a['update.kb'] = Read-PvsUpdates }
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
    if ($PSVersionTable.PSVersion.Major -lt 4) { return 'This Windows has an old PowerShell (' + $PSVersionTable.PSVersion + '). Version 4 or 5.1 is needed. Windows Server 2012 R2 and newer have it.' }
    if ([string]$ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { return 'A rule on this machine limits what PowerShell scripts may do (language mode ' + $ExecutionContext.SessionState.LanguageMode + '). The script would give wrong answers. Use a test machine without that rule.' }
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { return 'This is the 32 bit PowerShell on a 64 bit Windows. Close this window and start "Windows PowerShell" without "(x86)" in its name.' }
    return $null
}
# endregion PROVASET READER

# What is read, in words for a person. Every question of the file belongs to one line.
$PvsPlan = @(
    @('os.', 'Which Windows this is: release, build, number of the last update, edition, processor type'),
    @('update.', 'Which updates are installed and when, whether a restart is waiting, what was started last and when'),
    @('run.', 'About this run: version of PowerShell, language of Windows, kind of login'),
    @('reg.', 'Twelve settings of the registry that decide about known flaws, for example old file sharing (SMB 1)'),
    @('svc.', 'Seven services: whether they exist, start with Windows, and run'),
    @('role.', 'Seven roles of a server: whether they are installed'),
    @('net.', 'Which network ports are open. Addresses of this machine are replaced'),
    @('secureboot.', 'Whether Secure Boot is on, and whether an old certificate is revoked'),
    @('rights.', 'Whether this account may open some places. Only yes, no or a number, never what is in them'),
    @('ssh.', 'Whether the SSH server is there and set up as Provaset needs it. No line of its settings is copied'),
    @('task.', 'Whether the task of Provaset is there'),
    @('programs.', 'Which programs of a short list are installed, and their version: Office, Exchange, SQL Server, 7-Zip and others that are often attacked. Every other program stays unnamed'),
    @('guard.', 'Whether an ordinary account could change the files of Provaset')
)

# What a private PC keeps for itself. For test W1 it is enough to know whether an account may read it.
$PvsPrivate = 'net.listeners', 'update.last_boot', 'update.started_at', 'rights.uninstall_64', 'rights.uninstall_32'
$OwnPc = $Test -eq 'W1-own-pc'

$DoNotAsk = [bool]$Yes
# Why the script stops, in a sentence without a name and without a folder. Empty: an error that nobody expected.
$script:Sentence = ''

function Write-Plain { param([string]$Text) Write-Host $Text }

function Stop-Pvs {
    param([string]$Sentence)
    $script:Sentence = $Sentence
    throw $Sentence
}

function Show-Plan {
    Write-Plain ''
    Write-Plain 'PROVASET RECORDER FOR WINDOWS. It reads. It changes no setting, and it writes one file.'
    Write-Plain ''
    Write-Plain 'It will read:'
    foreach ($line in $PvsPlan) { Write-Plain ('  - ' + $line[1]) }
    Write-Plain ''
    if ($OwnPc) {
        Write-Plain 'This is your own PC. So the open ports, the times of the last start and the programs do not go'
        Write-Plain 'into the file. It only says whether this account may read them.'
        Write-Plain ''
    }
    Write-Plain 'It will NOT keep or show: names of people, computers or domains, serial numbers. Windows puts'
    Write-Plain 'some of them beside an answer, and they stay in memory until the script ends.'
    Write-Plain 'It never asks for passwords, keys, product keys, documents, browser data or mail.'
    Write-Plain 'It opens no connection to another computer.'
    Write-Plain ''
    Write-Plain 'Windows itself notes in its logs that a script ran and that the list of updates was asked for,'
    Write-Plain 'keeps a cache file of PowerShell, and may start its update service for a moment.'
    Write-Plain ''
}

function Read-Consent {
    param([string]$Question)
    if ($DoNotAsk) { return $true }
    $answer = $null
    try { $answer = Read-Host ($Question + ' Type yes or no') } catch { $answer = $null }
    if ($null -eq $answer) { Stop-Pvs 'Nobody can be asked in this window. Start the script again with -Yes at the end.' }
    return ([string]$answer).Trim() -in @('yes', 'y')
}

function Hide-PvsPrivate {
    # Takes the value away and leaves that there was one. An answer that was refused, missing or failed stays.
    param([System.Collections.IDictionary]$Answers)
    # The programs tell even more about a person.
    foreach ($id in @($PvsPrivate) + @($Answers.Keys | Where-Object { $_ -like 'programs.*' })) { if ($Answers[$id].state -eq 'ok') { $Answers[$id] = New-PvsAnswer 'failed' $null 'NotKept' } }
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
    # No question asks for a name. This is a second look: an answer that is the name of the computer, the
    # user or the domain, or holds it, is thrown away. Signs do not count: SRV-BERLIN-01 is SRVBERLIN01.
    # Returns how many there were.
    param([System.Collections.IDictionary]$Answers)
    $signs = '[^\p{L}\p{Nd}]'
    $common = 'server', 'servercore', 'client', 'x64', 'x86', 'arm64', 'standard', 'datacenter', 'enterprise', 'professional', 'education', 'core', 'eval', 'interactive', 'network', 'batch', 'service', 'other'
    $names = @(foreach ($name in $env:COMPUTERNAME, $env:USERNAME, $env:USERDOMAIN, $env:USERDNSDOMAIN) {
            $name = ([string]$name).ToLowerInvariant() -replace $signs, ''
            if ($name.Length -gt 2 -and $name -notin $common) { $name }
        })
    $count = 0
    foreach ($id in @($Answers.Keys)) {
        $a = $Answers[$id]
        if ($a.state -ne 'ok' -or $a.value -isnot [string]) { continue }
        $value = $a.value.ToLowerInvariant() -replace $signs, ''
        foreach ($name in $names) {
            if ($value -eq $name -or $name.Length -gt 3 -and $value.Contains($name)) {
                $Answers[$id] = New-PvsAnswer 'failed' $null 'HoldsAName'
                $count++
                break
            }
        }
    }
    return $count
}

function Get-PvsDriveKind {
    param([string]$Root)
    return [string](New-Object System.IO.DriveInfo($Root)).DriveType
}

function Test-PvsNetworkFolder {
    # A folder on another computer. Only the text and the kind of the drive are looked at: nothing is opened.
    param([string]$Path)
    if ($Path -match '^([^:]*::)?[\\/]{2}') { return $true }
    $root = [System.IO.Path]::GetPathRoot($Path)
    if (-not $root) { return $false }
    return (Get-PvsDriveKind -Root $root) -eq 'Network'
}

function Test-PvsLink {
    # A folder that only points to another place, or that lies below one. The other place can be on another
    # computer or be copied into a cloud. From the top down, so that nothing behind a link is opened.
    param([string]$Path)
    $chain = New-Object System.Collections.ArrayList
    for ($d = New-Object System.IO.DirectoryInfo($Path); $null -ne $d; $d = $d.Parent) { $chain.Insert(0, $d) }
    foreach ($d in $chain) {
        $marks = [int]$d.Attributes
        if ($marks -eq -1) { return $false } # it is not there, and the next check says so
        if (($marks -band [int][System.IO.FileAttributes]::ReparsePoint) -ne 0) { return $true }
    }
    return $false
}

function Test-PvsOpenPlace {
    # Whether somebody who is no administrator can change this script or its folder, as far as Windows says it
    if (-not $PSCommandPath) { return $false }
    $a = Read-PvsGuard -Path $PSScriptRoot, $PSCommandPath
    return $a.state -eq 'ok' -and $a.value
}

function Get-PvsTarget {
    # A new name for each run. An older file is never touched.
    param([string]$Folder, [string]$Test, [string]$Account)
    $elsewhere = 'The folder is on another computer. Choose a folder on this machine, for example -Folder C:\ProvasetTest'
    $place = $Folder
    if (-not $place) { $place = (Get-Location -PSProvider FileSystem).ProviderPath }
    if (Test-PvsNetworkFolder $place) { Stop-Pvs $elsewhere }
    try { $place = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($place) } catch { Stop-Pvs 'The folder does not exist.' }
    if (Test-PvsNetworkFolder $place) { Stop-Pvs $elsewhere }
    if (Test-PvsLink $place) { Stop-Pvs 'The folder is a link to another place, which can be on another computer. Choose a folder that is none, for example -Folder C:\ProvasetTest' }
    if (-not (Test-Path -LiteralPath $place -PathType Container)) { Stop-Pvs 'The folder does not exist.' }
    foreach ($n in 1..99) {
        $extra = ''
        if ($n -gt 1) { $extra = "-$n" }
        $path = Join-Path $place ("provaset-facts-$Test-$Account$extra.json")
        if (-not (Test-Path -LiteralPath $path)) { return $path }
    }
    Stop-Pvs 'There are already 99 recorded files in the folder. Use another one: -Folder'
}

function Get-PvsSaveSentence {
    # Why a file could not be written, without the path that Windows puts into its own sentence.
    param($ErrorRecord)
    $e = $ErrorRecord.Exception
    while ($null -ne $e.InnerException) { $e = $e.InnerException }
    if ($e -is [System.UnauthorizedAccessException]) { return 'This account may not write into the folder. Choose another one, for example -Folder C:\Users\Public' }
    if ($e -is [System.IO.DirectoryNotFoundException]) { return 'The folder is not there any more.' }
    # The lower half of the number is the error of Windows: 39 and 112 disk full, 80 and 183 the file exists
    $number = $e.HResult -band 0xFFFF
    if ($e -is [System.IO.IOException] -and ($number -eq 39 -or $number -eq 112)) { return 'The disk is full.' }
    if ($e -is [System.IO.IOException] -and ($number -eq 80 -or $number -eq 183)) { return 'A file with the same name appeared in this very moment. Start the script again.' }
    return ''
}

function Save-PvsText {
    param([string]$Path, [string]$Text)
    $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($Text)
    $stream = $null
    $whole = $false
    try {
        # CreateNew: fails when the file exists, also when it appears in this very moment.
        $stream = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write)
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Close()
        $whole = $true
    }
    finally {
        # A full disk, or Ctrl+C, which runs this part and no catch. Half a file is worse than none, and it is
        # the one that this script has just made.
        if ($null -ne $stream -and -not $whole) {
            try { $stream.Close() } catch { $whole = $false }
            [System.IO.File]::Delete($Path)
        }
    }
}

function Get-PvsRestart {
    # "yes" when one of the three signs that Microsoft describes says so, "no" when both keys were read and say no.
    param([System.Collections.IDictionary]$Answers)
    foreach ($id in 'update.reboot_pending', 'update.reboot_required', 'update.agent_restart') { if ($Answers[$id].state -eq 'ok' -and $Answers[$id].value) { return 'yes' } }
    foreach ($id in 'update.reboot_pending', 'update.reboot_required') { if ($Answers[$id].state -ne 'ok') { return 'NOT KNOWN (' + $Answers[$id].state + ')' } }
    return 'no'
}

function Test-PvsNothingNew {
    # Whether the store of Windows was read and names no monthly update that came after the last start. The
    # kernel can carry a number that is a little lower than its own update, so a higher number alone is not enough.
    param([System.Collections.IDictionary]$Answers)
    if ($Answers['update.rollups'].state -ne 'ok' -or $Answers['update.started_build'].state -ne 'ok') { return $false }
    $runs = [version]$Answers['update.started_build'].value # 10.0.20348.587
    $since = if ($Answers.Contains('update.started_at') -and $Answers['update.started_at'].state -eq 'ok') { $Answers['update.started_at'].value } else { '' }
    foreach ($entry in $Answers['update.rollups'].value) {
        $has = [version]$entry.version # 20348.6016.1.8
        # Both times have one form, so the later one is the greater text.
        $old = $since -and $entry.Contains('at') -and $entry.at -clt $since
        if ($has.Major -eq $runs.Build -and $has.Minor -gt $runs.Revision -and -not $old) { return $false }
    }
    return $true
}

function Get-PvsNotes {
    # Sentences for the person, when the step and the machine do not fit together.
    param([System.Collections.IDictionary]$Answers, [string]$Account, [string]$Test)
    $restart = Get-PvsRestart $Answers
    # On the own PC an administrator in an ordinary window stands in for the ordinary user, so that nobody has to
    # make a second account. run.admin_unused says it in the file.
    if ($Test -ne 'W1-own-pc' -and $Account -eq 'standard' -and $Answers['run.admin_unused'].state -eq 'ok' -and $Answers['run.admin_unused'].value) {
        'This account is an administrator, and the window was not opened "as administrator". So this is neither the answer of an administrator nor of an ordinary user.'
    }
    if ($Test -eq 'W5-before' -and $restart -eq 'yes') { 'Windows already waits for a restart. Restart it, and record this step again.' }
    if ($Test -eq 'W5-installed' -and $restart -like 'NOT KNOWN*') { 'It is not known here whether a restart is waiting. For an ordinary user that is a result and no mistake: keep the file and go on.' }
    if ($Test -eq 'W5-installed' -and $restart -eq 'yes' -and (Test-PvsNothingNew $Answers)) {
        'Windows waits for a restart, but its store names no monthly update that is newer than the Windows that runs. Does Windows Update say that the monthly update for Windows itself, not only the one for .NET, waits for a restart? If so, keep the file and go on. If not, let it finish or try it again, and record this step again.'
    }
    if ($Test -eq 'W5-installed' -and $restart -eq 'no') { 'No sign says that a restart is waiting. Has the machine restarted, or is an update still being installed? If neither is so, this is an important result: keep the file and go on.' }
    if ($Test -eq 'W5-restarted' -and $restart -eq 'yes') { 'Windows still waits for a restart. Restart it once more, and record this step again.' }
}

function Show-Summary {
    param([System.Collections.IDictionary]$Answers, [string]$Account, [string]$Test, [int]$Replaced)
    $count = @{ ok = 0; missing = 0; refused = 0; failed = 0; notkept = 0 }
    $broken = @()
    foreach ($id in $Answers.Keys) {
        $state = $Answers[$id].state
        if ($Answers[$id]['why'] -eq 'NotListed') { $state = 'refused' } # Windows does not show it to this account
        if ($Answers[$id]['why'] -eq 'NotKept') { $state = 'notkept' }
        $count[$state]++
        if ($state -eq 'failed') { $broken += '      ' + $id + ' (' + $Answers[$id]['why'] + ')' }
    }
    $build = @('os.major', 'os.minor', 'os.build', 'os.ubr') | ForEach-Object { if ($Answers[$_].state -eq 'ok') { [string]$Answers[$_].value } else { '?' } }
    $started = '?'
    if ($Answers['update.started_build'].state -eq 'ok') { $started = $Answers['update.started_build'].value }
    Write-Plain ''
    Write-Plain 'SUMMARY'
    Write-Plain ('  Step and account:       ' + $Test + ', ' + $Account)
    Write-Plain ('  Windows build:          ' + ($build -join '.'))
    Write-Plain ('  Started with:           ' + $started)
    Write-Plain ('  Restart waiting:        ' + (Get-PvsRestart $Answers))
    Write-Plain ('  Questions answered:     ' + ($count.ok + $count.missing) + ' of ' + $Answers.Count + ' (' + $count.missing + ' times the answer is "not there")')
    Write-Plain ('  Refused or not shown:   ' + $count.refused + '. That is normal, above all for an ordinary user')
    Write-Plain ('  Did not work:           ' + $count.failed)
    foreach ($line in $broken) { Write-Plain $line }
    if ($count.notkept) { Write-Plain ('  Read and not kept:      ' + $count.notkept + '. They stay on this PC') }
    Write-Plain ('  Addresses replaced:     ' + $Replaced)
    foreach ($note in @(Get-PvsNotes -Answers $Answers -Account $Account -Test $Test)) {
        Write-Plain ''
        Write-Plain ('PLEASE NOTE: ' + $note)
    }
}

$target = ''
try {
    $reason = Test-PvsSystem
    if ($reason) { Stop-Pvs $reason }
    Show-Plan
    $account = Get-PvsAccount
    if ($account -eq 'administrator' -and (Test-PvsOpenPlace)) {
        Write-Plain 'PLEASE NOTE: other accounts of this machine can change this script, and you start it with all rights.'
        Write-Plain 'Is somebody else using this machine? Then say no, copy the script into a new folder below'
        Write-Plain 'C:\Program Files, and start it there.'
        Write-Plain ''
    }
    if ($WhatIfPreference) {
        Write-Plain 'You asked only to look (-WhatIf). Nothing was read and nothing was written.'
        exit 0
    }
    if (-not (Read-Consent 'Read these things now?')) {
        Write-Plain 'Stopped. Nothing was read and nothing was written.'
        exit 1
    }
    $through = 'console'
    if ($env:SSH_CONNECTION) { $through = 'ssh' }
    $target = Get-PvsTarget -Folder $Folder -Test $Test -Account $account
    Write-Plain ''
    $priority = Set-PvsPriority 'BelowNormal'
    try { $answers = Get-PvsAnswers -Account $account -Tell { param($What) Write-Plain ('Reading ' + $What + ' ...') } }
    finally { [void](Set-PvsPriority $priority) } # the window stays open and goes on with what it had before
    if ($OwnPc) { Hide-PvsPrivate -Answers $answers }
    $replaced = (Hide-PvsAddress -Answers $answers) + (Hide-PvsName -Answers $answers)
    $head = New-PvsHead -Recorder 'record-provaset' -Account $account -Through $through
    $head['test'] = $Test
    $head['replaced'] = $replaced
    $text = ConvertTo-PvsDocument -Head $head -Answers $answers
    $secret = Find-PvsSecret -Text $text
    if ($secret) {
        # The name of the question helps to find a false alarm. Its answer is never shown.
        $where = @(foreach ($id in $answers.Keys) { if (Find-PvsSecret -Text (ConvertTo-PvsJson $answers[$id])) { $id } }) -join ', '
        if (-not $where) { $where = 'none alone' }
        Write-Plain ''
        Write-Plain ('STOPPED. The result holds something that looks like ' + $secret + '. Question: ' + $where + '.')
        Write-Plain 'No file was written. Please report this sentence, and nothing else from this machine.'
        exit 3
    }
    Write-Plain ''
    Write-Plain 'This is the whole content of the file:'
    Write-Plain ''
    Write-Plain $text
    Show-Summary -Answers $answers -Account $account -Test $Test -Replaced $replaced
    Write-Plain ''
    if (-not (Read-Consent "Write this to $target ?")) {
        Write-Plain 'Stopped. No file was written.'
        exit 1
    }
    if (-not $PSCmdlet.ShouldProcess($target, 'Write one new file')) {
        Write-Plain 'Stopped. No file was written.'
        exit 1
    }
    try { Save-PvsText -Path $target -Text $text }
    catch {
        $script:Sentence = Get-PvsSaveSentence $_
        throw
    }
    Write-Plain ''
    Write-Plain ('Done. The file is ' + $target)
    Write-Plain 'The script changed no setting and wrote this one file. Read it with Notepad before you give it to anybody.'
    exit 0
}
catch {
    Write-Plain ''
    Write-Plain 'THE SCRIPT STOPPED AND WROTE NOTHING. It changed no setting.'
    if ($script:Sentence) { Write-Plain ('Reason: ' + $script:Sentence) }
    else {
        # Never the text of the error: it can hold a name or a folder.
        $kind = 'unknown'
        try { $a = New-PvsFailure $_; $kind = $a.state + ' ' + $a['why'] } catch { $kind = 'unknown' }
        Write-Plain ('Reason: an error that nobody expected, ' + $kind + ', in line ' + $_.InvocationInfo.ScriptLineNumber)
        Write-Plain 'This script has run on few real Windows machines, so a mistake in it is possible.'
    }
    Write-Plain 'Please report the line "Reason". It holds no name and no folder.'
    if ($target) { Write-Plain ('Only for you, do not report this line: the file would have been ' + $target) }
    exit 2
}
