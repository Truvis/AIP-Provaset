<#
.SYNOPSIS
Prepares this Windows machine so that Provaset can read it over the network, checks that, or takes it all back.

.DESCRIPTION
Start it as administrator, in Windows PowerShell (not PowerShell 7):

  powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\Prepare-ProvasetTarget.ps1 -Key 'ssh-ed25519 AAAA...' -From 192.168.56.10

It shows what it is going to do and asks. After that:

  - The SSH server of Windows runs. When it is missing, Windows fetches it from Windows Update. That can take
    20 minutes, and a rule of your company can refuse it.
  - There is an account "provaset" without any group. It has a random password that nobody sees and that is not
    kept. It cannot sign in at the screen or over remote desktop. It gets in with the key of the scanner only,
    and only from the address of the scanner.
  - Whatever the account asks for, the SSH server starts one small program, and that prints one file.
  - A task of Windows writes this file every four hours and after each start. It runs with full rights, because
    Windows shows an ordinary account only a part. It takes nothing from outside.

So somebody who steals the key of the scanner can read this one file, and nothing else.

An SSH server that is in use here keeps its settings. The new lines stand in one marked block that counts for
the account "provaset" alone, and they are tried out before they count.

  -Key TEXT      the public key of the scanner. The console shows it. It is no secret
  -From ADDRESS  the address of the scanner, or its network, such as 192.168.56.0/24. More than one: with commas
  -Check         changes nothing, and says what is right and what is not
  -Undo          takes everything back, and says what stays
  -WhatIf        shows what would be done, and does nothing
  -Yes           answers the question with yes

It can be run again, for example with a new key.
Exit code 0: done, or everything is right. 1: the answer was no. 2: it was refused or it failed. 3: -Check found
something that is wrong.

This has never run on a real Windows machine: it was tested with a played one on Linux.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$Key,
    [string]$From,
    [switch]$Check,
    [switch]$Undo,
    [switch]$Yes
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$PvtUser = 'provaset'
$PvtMark = 'Provaset scan account, made by its set-up' # at most 48 signs: learn.microsoft.com, New-LocalUser
$PvtRule = 'Provaset-SSH-In'
$PvtWideRule = 'OpenSSH-Server-In-TCP' # learn.microsoft.com, openssh_install_firstuse
$PvtTask = 'Facts'
$PvtTaskFolder = '\Provaset\'
$PvtCapability = 'OpenSSH.Server~~~~0.0.1.0' # the same page
$PvtSystem = 'S-1-5-18'
$PvtAdministrators = 'S-1-5-32-544'
# The user rights that keep the account from the screen and from remote desktop. learn.microsoft.com, "Deny log on
# locally" and "Deny log on through Remote Desktop Services"
$PvtDenials = 'SeDenyInteractiveLogonRight', 'SeDenyRemoteInteractiveLogonRight'
$PvtBegin = '# BEGIN PROVASET: only for the scan account. Prepare-ProvasetTarget.ps1 -Undo takes these lines out'
$PvtBreak = ', and the line break in front of them'
$PvtEnd = '# END PROVASET'

# region PROVASET PROGRAMS
# The three programs that this script writes to the machine, word for word as in their own files.

$PvtSendFacts = @'
<#
.SYNOPSIS
Prints the facts about this Windows machine that its task has written. This is all that the account of the
scanner can do here.

.DESCRIPTION
The SSH server of Windows starts this program for the account "provaset", whatever that account asks for
(ForceCommand in sshd_config). It takes no parameters. It reads one file and writes nothing.

From outside it takes one word, the question of the scanner: "facts-" and 32 signs. It compares the word
with this form and prints the 32 signs around the document, so that the scanner knows that the answer was
made for its question. Nothing else is done with the word. Without it the program prints that it refuses.

This has never run on a real Windows machine: it was tested behind a real SSH server on Linux.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$once = ''
if ([string]$env:SSH_ORIGINAL_COMMAND -cmatch '\Afacts-([0-9a-f]{32})\z') { $once = $Matches[1] }
if (-not $once) {
    [Console]::Out.Write("-----PROVASET REFUSED-----`n")
    exit 3
}
$why = 'TooLarge'
try {
    $file = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData) + '\Provaset\facts.json'
    # The task may put a new file in its place while this one is read.
    $share = [System.IO.FileShare]'ReadWrite, Delete'
    $stream = [System.IO.File]::Open($file, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share)
    try {
        if ($stream.Length -le 16MB) {
            $text = (New-Object System.IO.StreamReader($stream, [System.Text.Encoding]::ASCII)).ReadToEnd()
            $clock = [datetime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [System.Globalization.CultureInfo]::InvariantCulture)
            [Console]::Out.Write("-----BEGIN PROVASET FACTS 1 $once $clock-----`n$text`n-----END PROVASET FACTS $once-----`n")
            $why = ''
        }
    }
    finally { $stream.Close() }
}
catch {
    # Only the kind of the error: this output goes over the network.
    $e = $_.Exception
    while ($null -ne $e) {
        $why = $e.GetType().Name
        if ($e -is [System.IO.FileNotFoundException] -or $e -is [System.IO.DirectoryNotFoundException]) { $why = 'NoFacts'; break }
        if ($e -is [System.UnauthorizedAccessException]) { $why = 'NotAllowed'; break }
        $e = $e.InnerException
    }
}
if ($why) {
    [Console]::Out.Write("-----PROVASET FAILED $why-----`n")
    exit 2
}
exit 0
'@

$PvtSaveFacts = @'
<#
.SYNOPSIS
Writes the facts about this Windows machine into one file, for the scanner of Provaset.

.DESCRIPTION
The task "Facts" in the folder "Provaset" of the Task Scheduler runs this as SYSTEM, every four hours and
after each start of the machine. It takes no parameters and no input, and it opens no connection. It runs
Read-ProvasetFacts.ps1 beside it, which only reads, and writes facts.json in C:\ProgramData\Provaset. There
only administrators and Windows itself may write, and the account of the scanner may only read.

When the reading fails, the old file stays and gets too old, and the scanner says so. The file facts.error
then holds one word, the kind of the error.

This has never run on a real Windows machine: it was tested with written answers on Linux.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$folder = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData) + '\Provaset'
$file = "$folder\facts.json"
$new = "$folder\facts.new"
$failed = "$folder\facts.error"
$why = 'NoDocument'
try {
    $lines = @(& "$PSScriptRoot\Read-ProvasetFacts.ps1")
    $last = $lines.Count - 1
    if ($last -ge 2 -and [string]$lines[0] -ceq '-----BEGIN PROVASET FACTS-----' -and [string]$lines[$last] -ceq '-----END PROVASET FACTS-----') {
        [System.IO.File]::WriteAllText($new, [string]::Join("`n", $lines[1..($last - 1)]), [System.Text.Encoding]::ASCII)
        # In one step, so that nobody reads half of a document
        if ([System.IO.File]::Exists($file)) { [System.IO.File]::Replace($new, $file, [NullString]::Value) }
        else { [System.IO.File]::Move($new, $file) }
        [System.IO.File]::Delete($failed)
        exit 0
    }
    if ($last -ge 0 -and [string]$lines[$last] -cmatch '^-----PROVASET FAILED ([A-Za-z0-9]{1,60})-----$') { $why = $Matches[1] }
}
catch {
    $e = $_.Exception
    while ($null -ne $e.InnerException) { $e = $e.InnerException }
    $why = $e.GetType().Name
}
try { [System.IO.File]::WriteAllText($failed, $why, [System.Text.Encoding]::ASCII) } catch { exit 1 }
exit 2
'@

$PvtReadFacts = @'
<#
.SYNOPSIS
Reads the facts that Provaset needs about this Windows machine and prints them. Changes no setting.

.DESCRIPTION
Prints one JSON document between two marker lines. It takes no parameters and no input: what it reads
is the closed list below. On a machine that Prepare-ProvasetTarget.ps1 has set up, a task of Windows runs
it through Save-ProvasetFacts.ps1. A person who wants to record a test machine uses Record-Provaset.ps1.

Version 1.1 ran on one real Windows 11. The part about programs is new and has never run on a real Windows
machine: it was tested with written answers on Linux.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

# region PROVASET READER 1.3
# This part stands word for word in Read-ProvasetFacts.ps1 and in Record-Provaset.ps1.
# It only reads. It holds the complete list of what is read: nothing else can be asked for.

$PvsReaderVersion = '1.3'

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
        $away = @($known.GetSubKeyNames() | Where-Object { $_ -match $people -and $here -notcontains $_ }).Count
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
    $a['guard.program_writable_by_others'] = Read-PvsGuard -Path ((Get-PvsPlace 'programs') + '\Provaset')
    $a['guard.facts_writable_by_others'] = Read-PvsGuard -Path "$data\Provaset\facts.json"
    $a['guard.ssh_config_writable_by_others'] = Read-PvsGuard -Path "$data\ssh\sshd_config"
    $a['guard.ssh_key_writable_by_others'] = Read-PvsGuard -Path "$data\ssh\provaset_authorized_keys"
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

function Get-PvsHostKeys {
    # The public host keys of the SSH server. They say of which machine the answers are, so that nobody takes a
    # document from another machine for one of this. The word behind a key holds the name of the computer and is left out.
    $keys = New-Object System.Collections.ArrayList
    foreach ($kind in 'ed25519', 'ecdsa', 'rsa') {
        try { $line = [string]@(Get-PvsLines -Path ((Get-PvsPlace 'data') + "\ssh\ssh_host_${kind}_key.pub"))[0] } catch { continue }
        if ($line -cmatch '^((ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)) [A-Za-z0-9+/]{20,1400}={0,2})( |$)') { [void]$keys.Add($Matches[1]) }
    }
    return , $keys.ToArray()
}

try {
    $reason = Test-PvsSystem
    if ($reason) { throw $reason }
    [void](Set-PvsPriority 'BelowNormal')
    $account = Get-PvsAccount
    $through = 'console'
    if ($env:SSH_CONNECTION) { $through = 'ssh' }
    $head = New-PvsHead -Recorder 'read-provasetfacts' -Account $account -Through $through
    $keys = Get-PvsHostKeys
    if ($keys.Count -gt 0) { $head['host_keys'] = $keys }
    $text = ConvertTo-PvsDocument -Head $head -Answers (Get-PvsAnswers -Account $account)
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
'@
# endregion PROVASET PROGRAMS

# --- the places where the machine is touched ------------------------------------------

function Get-PvtPlace {
    param([string]$Name)
    $programs = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles) + '\Provaset'
    $data = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
    switch ($Name) {
        'system' { return [Environment]::SystemDirectory }
        'programs' { return $programs }
        'notes' { return "$programs\before.json" }
        'copy' { return "$programs\sshd_config.before" }
        'data' { return "$data\Provaset" }
        'ssh' { return "$data\ssh" }
        'config' { return "$data\ssh\sshd_config" }
        'keys' { return "$data\ssh\provaset_authorized_keys" }
    }
}

function Test-PvtAdministrator {
    $me = New-Object System.Security.Principal.WindowsPrincipal([System.Security.Principal.WindowsIdentity]::GetCurrent())
    return $me.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-PvtShell {
    # What this script itself runs in: the language mode, 32 bit on 64 bit, and the edition
    return @([string]$ExecutionContext.SessionState.LanguageMode, ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess), $PSVersionTable.PSVersion.Major)
}

function Invoke-PvtProgram {
    # Starts one of four programs of Windows and waits. What it writes as an error text is no error of this script.
    param([string]$Program, [string[]]$Arguments)
    $ErrorActionPreference = 'Continue'
    $lines = @(& $Program @Arguments 2>&1 | ForEach-Object { [string]$_ })
    return @{ Code = [int]$LASTEXITCODE; Lines = $lines }
}

function Get-PvtBytes {
    # The bytes of a file, nothing when it is not there
    param([string]$Path)
    if (-not [System.IO.File]::Exists($Path)) { return $null }
    return , [System.IO.File]::ReadAllBytes($Path)
}

function Set-PvtBytes {
    # Writes into the file that is there, so that its rights stay
    param([string]$Path, [byte[]]$Bytes)
    [System.IO.File]::WriteAllBytes($Path, $Bytes)
}

function Test-PvtFolder { param([string]$Path) return [System.IO.Directory]::Exists($Path) }

function Get-PvtNames {
    # The names in a folder
    param([string]$Path)
    if (-not (Test-PvtFolder $Path)) { return @() }
    return @([System.IO.Directory]::GetFileSystemEntries($Path) | ForEach-Object { [System.IO.Path]::GetFileName($_) })
}

function New-PvtFolder {
    # A folder that only administrators and Windows itself may open, from its first moment on. It inherits nothing.
    param([string]$Path)
    $rights = New-Object System.Security.AccessControl.DirectorySecurity
    $rights.SetSecurityDescriptorSddlForm('O:BAG:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
    [void][System.IO.Directory]::CreateDirectory($Path, $rights)
}

function Remove-PvtFile { param([string]$Path) if ([System.IO.File]::Exists($Path)) { [System.IO.File]::Delete($Path) } }

function Remove-PvtFolder {
    # Only when it is empty
    param([string]$Path)
    if (-not (Test-PvtFolder $Path)) { return $true }
    if (@(Get-PvtNames $Path).Count -gt 0) { return $false }
    [System.IO.Directory]::Delete($Path, $false)
    return $true
}

function New-PvtPassword {
    # 68 random signs. They exist in memory for a moment, nobody sees them, and nothing keeps them.
    $signs = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
    $bytes = New-Object byte[] 64
    $random = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $random.GetBytes($bytes)
    $password = New-Object System.Security.SecureString
    foreach ($b in $bytes) { $password.AppendChar($signs[$b % 64]) }
    foreach ($c in 'A', 'a', '1', '-') { $password.AppendChar([char]$c) } # what a rule about passwords can ask for
    [Array]::Clear($bytes, 0, $bytes.Length)
    $password.MakeReadOnly()
    return $password
}

function Get-PvtSetting {
    # One text of the registry below HKEY_LOCAL_MACHINE, '' when it is not there
    param([string]$Path, [string]$Name)
    $root = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    $key = $root.OpenSubKey($Path, $false)
    if ($null -eq $key) { return '' }
    $value = [string]$key.GetValue($Name, '')
    $key.Close()
    return $value
}

function Remove-PvtTaskFolder {
    # learn.microsoft.com, TaskFolder.DeleteFolder. There is no command of PowerShell for it.
    $service = New-Object -ComObject 'Schedule.Service'
    $service.Connect()
    $service.GetFolder('\').DeleteFolder($PvtTaskFolder.Trim('\'), 0)
}

function Start-PvtPause { param([int]$Seconds) Start-Sleep -Seconds $Seconds }

# --- words ------------------------------------------------------------------------------

function Write-Pvt { param([string]$Text = '') Write-Host $Text }

function Stop-Pvt {
    # Ends the script with a sentence for a person
    param([string]$Text)
    throw (New-Object System.InvalidOperationException($Text))
}

# --- what is there ------------------------------------------------------------------------

function Get-PvtService {
    # learn.microsoft.com, Win32_Service: PathName, StartMode (Auto, Manual, Disabled), State
    $s = @(Get-CimInstance -ClassName Win32_Service -Filter "Name='sshd'" -Property Name, PathName, StartMode, State -ErrorAction Stop)
    if ($s.Count -eq 0) { return $null }
    $path = [string]$s[0].PathName
    if ($path -notmatch '^"?([A-Za-z]:\\[^"]*?\\sshd\.exe)"?(.*)$') { Stop-Pvt "The service sshd starts a program that is not the SSH server of Windows. This script leaves such a machine alone." }
    return @{ Program = $Matches[1]; More = $Matches[2].Trim(); Start = [string]$s[0].StartMode; Running = ([string]$s[0].State -eq 'Running') }
}

function Get-PvtAccount {
    $u = @(Get-LocalUser -ErrorAction Stop | Where-Object { $_.Name -eq $PvtUser })
    if ($u.Count -eq 0) { return $null }
    return @{ Sid = [string]$u[0].SID; Ours = ([string]$u[0].Description -ceq $PvtMark); Enabled = [bool]$u[0].Enabled }
}

function Get-PvtGroups {
    # The local groups that have the account as a member, by their numbers. Windows can fail to list a group, for
    # example when one of its members no longer exists. Then its number stands here with a question mark.
    param([string]$Sid)
    $found = @()
    foreach ($g in @(Get-LocalGroup -ErrorAction Stop)) {
        try { if (@(Get-LocalGroupMember -SID $g.SID -ErrorAction Stop | ForEach-Object { [string]$_.SID }) -contains $Sid) { $found += [string]$g.SID } }
        catch { $found += '?' + [string]$g.SID }
    }
    return $found
}

function Get-PvtRule {
    param([string]$Name)
    $r = @(Get-NetFirewallRule -Name $Name -ErrorAction SilentlyContinue)
    if ($r.Count -eq 0) { return 'none' }
    return [string]$r[0].Enabled # True or False
}

function Get-PvtTaskState {
    $t = @(Get-ScheduledTask -TaskPath $PvtTaskFolder -TaskName $PvtTask -ErrorAction SilentlyContinue)
    if ($t.Count -eq 0) { return $null }
    $info = Get-ScheduledTaskInfo -TaskPath $PvtTaskFolder -TaskName $PvtTask -ErrorAction Stop
    return @{ System = ([string]$t[0].Principal.UserId -in $PvtSystem, 'SYSTEM'); Running = ([string]$t[0].State -eq 'Running'); Last = [long]$info.LastTaskResult }
}

function Get-PvtNotes {
    # What this script wrote down before it changed the machine for the first time
    $bytes = Get-PvtBytes (Get-PvtPlace 'notes')
    if ($null -eq $bytes) { return $null }
    return [System.Text.Encoding]::ASCII.GetString($bytes) | ConvertFrom-Json
}

function Save-PvtNotes {
    param($Notes)
    Set-PvtBytes -Path (Get-PvtPlace 'notes') -Bytes ([System.Text.Encoding]::ASCII.GetBytes(($Notes | ConvertTo-Json)))
}

function Test-PvtOthers {
    # Whether somebody who is no administrator may change a file or a folder. The same rule as in Read-ProvasetFacts.ps1
    param([string]$Path)
    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    $trusted = @($PvtSystem, $PvtAdministrators, 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464', 'S-1-3-0')
    $sid = [System.Security.Principal.SecurityIdentifier]
    if ($acl.GetOwner($sid).Value -notin $trusted) { return $true }
    $write = 0x2 -bor 0x4 -bor 0x40 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
    foreach ($rule in $acl.GetAccessRules($true, $true, $sid)) {
        if ([string]$rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $trusted -and (([int]$rule.FileSystemRights) -band $write) -ne 0) { return $true }
    }
    return $false
}

# --- what a person typed ------------------------------------------------------------------

function ConvertTo-PvtKey {
    # The type and the key, without the comment behind them
    param([string]$Text)
    $Text = $Text.Trim()
    if ($Text -match 'PRIVATE KEY') { Stop-Pvt 'This is the private half of a key. It must never leave the scanner. Make a new key for the scanner, and give this script the public half, which begins with ssh-ed25519.' }
    if ($Text -cnotmatch '\A((ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)) [A-Za-z0-9+/]{60,1400}={0,2})( [A-Za-z0-9@._-]{1,100})?\z') { Stop-Pvt "-Key takes the public key of the scanner in one line, in single quotation marks: 'ssh-ed25519 AAAA...'. The console shows it." }
    $line = $Matches[1]
    $part = $line.Split(' ')
    try { $bytes = [Convert]::FromBase64String($part[1]) } catch { Stop-Pvt 'The public key is not complete. Copy the whole line again.' }
    # Its first bytes are the length of its type and the type once more: RFC 4253 section 6.6
    $long = $part[0].Length
    if ($bytes.Length -lt $long + 36 -or $bytes[3] -ne $long -or [System.Text.Encoding]::ASCII.GetString($bytes, 4, $long) -cne $part[0]) { Stop-Pvt 'The public key is not complete. Copy the whole line again.' }
    return $line
}

function ConvertTo-PvtAddresses {
    # Addresses and networks in the one form that the firewall and the SSH server both read
    param([string]$Text)
    $out = @()
    foreach ($entry in @($Text -split '[,\s]+' | Where-Object { $_ })) {
        $part = $entry.Split('/')
        $address = $null
        $good = $part.Count -le 2 -and ($part[0] -match '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' -or $part[0] -match '^[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*$') -and [System.Net.IPAddress]::TryParse($part[0], [ref]$address)
        if (-not $good) { Stop-Pvt "-From takes the address of the scanner, such as 192.168.56.10, or its network, such as 192.168.56.0/24. A name does not work here. This is neither: $entry" }
        $bytes = $address.GetAddressBytes()
        $most = $bytes.Length * 8
        $length = $most
        if ($part.Count -eq 2) {
            if ($part[1] -notmatch '^[0-9]{1,3}$' -or [int]$part[1] -gt $most) { Stop-Pvt "The number behind the stroke does not fit: $entry" }
            $length = [int]$part[1]
        }
        if ($length -lt $most / 4) { Stop-Pvt "$entry are too many addresses. Give the address of the scanner, or its own network." }
        for ($i = 0; $i -lt $bytes.Length; $i++) {
            $keep = [Math]::Max(0, [Math]::Min(8, $length - 8 * $i))
            $bytes[$i] = $bytes[$i] -band (256 - [int][Math]::Pow(2, 8 - $keep))
        }
        $network = (New-Object System.Net.IPAddress(, $bytes)).ToString()
        if ($length -lt $most) { $network = "$network/$length" }
        if ($out -notcontains $network) { $out += $network }
    }
    if ($out.Count -eq 0) { Stop-Pvt '-From is missing: the address of the scanner, such as 192.168.56.10. Only from there the machine then answers.' }
    if ($out.Count -gt 20) { Stop-Pvt '-From takes at most 20 addresses.' }
    return , $out
}

# --- the settings of the SSH server -------------------------------------------------------

# Every byte stays as it is, whatever letters the file has.
$PvtLatin = [System.Text.Encoding]::GetEncoding(28591)

function Get-PvtCommand {
    # What the SSH server starts for the account. There is no space in the name of the program and no % in the line, so that
    # both shells that can stand in between read it in the same way.
    return (Get-PvtPlace 'system') + '\WindowsPowerShell\v1.0\powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "' + (Get-PvtPlace 'programs') + '\Send-ProvasetFacts.ps1"'
}

function Split-PvtSettings {
    # The text in front of the block, the block, and the text behind it. The block is '' when there is none.
    param([string]$Text)
    $begins = [regex]::Matches($Text, '(?m)^# BEGIN PROVASET[^\n]*\n')
    $ends = [regex]::Matches($Text, '(?m)^# END PROVASET\r?(\n|\z)')
    if ($begins.Count -eq 0 -and $ends.Count -eq 0) { return @($Text, '', '') }
    if ($begins.Count -ne 1 -or $ends.Count -ne 1 -or $ends[0].Index -lt $begins[0].Index) { Stop-Pvt "The marks of the block of Provaset in $(Get-PvtPlace 'config') were changed. Take the lines between '# BEGIN PROVASET' and '# END PROVASET' out by hand, with both marks, and start again." }
    $from = $begins[0].Index
    $to = $ends[0].Index + $ends[0].Length
    $before = $Text.Substring(0, $from)
    if ($begins[0].Value.Contains($PvtBreak)) { $before = $before -replace '\r?\n\z', '' }
    return @($before, $Text.Substring($from, $to - $from), $Text.Substring($to))
}

function Add-PvtBlock {
    # Puts the block in front of the first "Match", because of several blocks that fit the first one counts
    # (man.openbsd.org, sshd_config). Without another "Match" it stands at the end and closes itself, so that a line
    # that somebody adds behind it later is not taken for one about this account.
    param([string]$Text, [bool]$OnlyUs)
    $line = "`n"
    if ($Text.Contains("`r`n") -or -not $Text) { $line = "`r`n" }
    $next = [regex]::Match($Text, '(?mi)^[ \t]*Match[ \t]')
    $at = $Text.Length
    $begin = $PvtBegin
    if ($next.Success) { $at = $next.Index }
    $front = ''
    if ($at -gt 0 -and $Text[$at - 1] -ne "`n") { $front = $line; $begin += $PvtBreak }
    $block = @($begin)
    if ($OnlyUs) { $block += '# The SSH server was not in use here. So nobody else gets in. Take the next line out when others are to use it.', "AllowUsers $PvtUser" }
    $block += @(
        "Match User $PvtUser"
        '    AuthorizedKeysFile __PROGRAMDATA__/ssh/provaset_authorized_keys'
        '    PubkeyAuthentication yes'
        '    AuthenticationMethods publickey'
        '    PasswordAuthentication no'
        '    PermitTTY no'
        '    DisableForwarding yes'
        '    AllowTcpForwarding no'
        "    AllowUsers $PvtUser"
        "    ForceCommand $(Get-PvtCommand)"
    )
    if (-not $next.Success) { $block += 'Match all' }
    $block += $PvtEnd
    return $Text.Substring(0, $at) + $front + [string]::Join($line, $block) + $line + $Text.Substring($at)
}

function Read-PvtSettings {
    # What counts for one person, as the SSH server itself reads a file. sshd prints one word and its value on a line.
    param([string]$Sshd, [string]$File, [string]$User)
    $r = Invoke-PvtProgram -Program $Sshd -Arguments '-T', '-f', $File, '-C', "user=$User,host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=22"
    if ($r.Code -ne 0) { Stop-Pvt ("The SSH server does not accept its settings. Its words: " + [string]::Join(' ', @($r.Lines | Select-Object -Last 3))) }
    return , @($r.Lines | Where-Object { $_ -match '^[A-Za-z0-9]+ ' } | ForEach-Object { $w = $_.Split(' ', 2); $w[0].ToLowerInvariant() + ' ' + $w[1] })
}

function Find-PvtFault {
    # What is wrong with the settings that count for the scan account, one sentence each. -Before looks only at what
    # others have set, before the block is there.
    param([string[]]$Settings, [string]$UsersGroup, [switch]$Before)
    $have = @{}
    foreach ($s in $Settings) { $w = $s.Split(' ', 2); if (-not $have.ContainsKey($w[0])) { $have[$w[0]] = @() }; $have[$w[0]] += $w[1] }
    $want = [ordered]@{ forcecommand = (Get-PvtCommand); permittty = 'no'; disableforwarding = 'yes'; allowtcpforwarding = 'no'; authenticationmethods = 'publickey'; passwordauthentication = 'no'; pubkeyauthentication = 'yes' }
    foreach ($k in $want.Keys) {
        if ($Before) { continue }
        if (-not $have.ContainsKey($k) -or $have[$k][0] -cne $want[$k]) { "$k is not '$($want[$k])' for the scan account. Another line of the file comes first." }
    }
    if (-not $Before -and (-not $have.ContainsKey('authorizedkeysfile') -or $have['authorizedkeysfile'][0] -notmatch 'provaset_authorized_keys$')) { 'The scan account does not use its own list of keys. Another line of the file comes first.' }
    if ($have.ContainsKey('chrootdirectory') -and $have['chrootdirectory'][0] -ne 'none') { 'ChrootDirectory is set for everybody. With it the program of the scan account does not start.' }
    # A variable from outside could make PowerShell load a foreign program
    if ($have.ContainsKey('acceptenv')) { 'AcceptEnv is set. The scan account could then send variables. Take that line out, or put it into a Match block for the people who need it.' }
    if ($have.ContainsKey('denyusers')) {
        foreach ($p in $have['denyusers']) { if ($PvtUser -like $p.Split('@')[0]) { 'DenyUsers keeps the scan account out.' } }
    }
    if ($have.ContainsKey('denygroups')) {
        foreach ($p in $have['denygroups']) { if ('users' -like $p -or 'openssh users' -like $p) { 'DenyGroups keeps the scan account out.' } }
    }
    if ($have.ContainsKey('allowgroups') -and -not ($UsersGroup -and $have['allowgroups'] -contains $UsersGroup)) { "AllowGroups lets only certain groups in, and the group 'OpenSSH Users' is not one of them. Add it there, so that this script can put the scan account into it." }
    $hosts = @(); if ($have.ContainsKey('hostkey')) { $hosts = @($have['hostkey'] | Where-Object { $_ -notmatch '(?i)[/\\]ssh[/\\]+ssh_host_[a-z0-9]+_key$' }) }
    if ($hosts.Count -gt 0) { 'The SSH server uses host keys in another place than usual (HostKey). The facts could not be tied to this machine.' }
}

function Get-PvtValue { param([string[]]$Settings, [string]$Name) return @($Settings | Where-Object { $_.StartsWith("$Name ") } | ForEach-Object { $_.Substring($Name.Length + 1) }) }

function Get-PvtUsersGroup {
    # The group of those who may use the SSH server, on Windows Server 2025 and newer Windows 11. In lower case, as sshd
    # compares it. Not checked: its number, and its name in other languages
    $g = @(Get-LocalGroup -ErrorAction Stop | Where-Object { [string]$_.SID -eq 'S-1-5-32-585' -or $_.Name -eq 'OpenSSH Users' })
    if ($g.Count -eq 0) { return '' }
    return ([string]$g[0].Name).ToLowerInvariant()
}

# --- the rights to sign in ----------------------------------------------------------------

function Read-PvtDenied {
    # Who is kept from signing in, by the name of the right. secedit writes one line for each: "SeDeny... = *S-1-5-32-546,Guest"
    $file = (Get-PvtPlace 'programs') + '\rights.inf'
    try {
        $r = Invoke-PvtProgram -Program ((Get-PvtPlace 'system') + '\secedit.exe') -Arguments '/export', '/areas', 'USER_RIGHTS', '/cfg', $file
        $bytes = Get-PvtBytes $file
        if ($r.Code -ne 0 -or $null -eq $bytes) { return $null }
        $text = [System.Text.Encoding]::Unicode.GetString($bytes)
        if ($text -notmatch '\[Privilege Rights\]') { return $null }
        $out = @{}
        foreach ($right in $PvtDenials) {
            $out[$right] = @()
            if ($text -match "(?m)^$right[ \t]*=[ \t]*([^\r\n]*)") { $out[$right] = @($Matches[1].Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
        }
        return $out
    }
    finally { Clear-PvtRights }
}

function Clear-PvtRights { foreach ($n in @(Get-PvtNames (Get-PvtPlace 'programs') | Where-Object { $_ -like 'rights.*' })) { Remove-PvtFile ((Get-PvtPlace 'programs') + "\$n") } }

function Set-PvtDenied {
    # Adds the account to both lists, or takes it out. secedit replaces a whole list, so the others in it are written again
    # as they were, and afterwards the lists are read once more. No other right stands in the file.
    param([string]$Sid, [bool]$Denied)
    $before = Read-PvtDenied
    if ($null -eq $before) { return $false }
    $want = @{}
    foreach ($right in $PvtDenials) {
        $want[$right] = @($before[$right] | Where-Object { $_ -ne "*$Sid" -and $_ -ne $PvtUser })
        if ($Denied) { $want[$right] += "*$Sid" }
    }
    $folder = Get-PvtPlace 'programs'
    $text = "[Unicode]`r`nUnicode=yes`r`n[Version]`r`nsignature=`"`$CHICAGO`$`"`r`nRevision=1`r`n[Privilege Rights]`r`n"
    foreach ($right in $PvtDenials) { $text += "$right = " + [string]::Join(',', $want[$right]) + "`r`n" }
    try {
        Set-PvtBytes -Path "$folder\rights.inf" -Bytes ([byte[]]([System.Text.Encoding]::Unicode.GetPreamble() + [System.Text.Encoding]::Unicode.GetBytes($text)))
        [void](Invoke-PvtProgram -Program ((Get-PvtPlace 'system') + '\secedit.exe') -Arguments '/configure', '/db', "$folder\rights.sdb", '/cfg', "$folder\rights.inf", '/areas', 'USER_RIGHTS', '/log', "$folder\rights.log", '/quiet')
    }
    finally { Clear-PvtRights }
    $after = Read-PvtDenied
    if ($null -eq $after) { return $false }
    foreach ($right in $PvtDenials) {
        # The name of an account can stand where its number was
        if ($after[$right].Count -ne $want[$right].Count) { return $false }
    }
    return $true
}

# --- the task -----------------------------------------------------------------------------

function Get-PvtTaskText {
    # learn.microsoft.com, Task Scheduler Schema. S-1-5-18 is Windows itself, in every language.
    $command = (Get-PvtPlace 'system') + '\WindowsPowerShell\v1.0\powershell.exe'
    $script = (Get-PvtPlace 'programs') + '\Save-ProvasetFacts.ps1'
    return @"
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Writes facts about this machine into C:\ProgramData\Provaset\facts.json for the scanner of Provaset. It only reads and opens no connection. Prepare-ProvasetTarget.ps1 made it, and -Undo removes it.</Description>
  </RegistrationInfo>
  <Triggers>
    <BootTrigger>
      <Delay>PT2M</Delay>
    </BootTrigger>
    <CalendarTrigger>
      <StartBoundary>2026-01-01T00:20:00</StartBoundary>
      <Repetition>
        <Interval>PT4H</Interval>
        <Duration>P1D</Duration>
      </Repetition>
      <RandomDelay>PT10M</RandomDelay>
      <ScheduleByDay>
        <DaysInterval>1</DaysInterval>
      </ScheduleByDay>
    </CalendarTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>$PvtSystem</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>PT20M</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>$command</Command>
      <Arguments>-NoLogo -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "$script"</Arguments>
    </Exec>
  </Actions>
</Task>
"@
}

# --- steps ----------------------------------------------------------------------------------

function Grant-PvtRights {
    # Only administrators and Windows itself may change what is there. The scan account may read, when it is named.
    # The numbers are the same in every language. learn.microsoft.com, icacls
    param([string]$Path, [string]$Reader, [switch]$Folder)
    $deep = ''
    if ($Folder) { $deep = '(OI)(CI)' }
    $rights = @($Path, '/inheritance:r', '/grant:r', "*${PvtSystem}:${deep}F", "*${PvtAdministrators}:${deep}F")
    if ($Reader) { $rights += "*${Reader}:${deep}RX" }
    $tool = (Get-PvtPlace 'system') + '\icacls.exe'
    $r = Invoke-PvtProgram -Program $tool -Arguments $rights
    if ($r.Code -eq 0) { $r = Invoke-PvtProgram -Program $tool -Arguments $Path, '/setowner', "*$PvtAdministrators" }
    if ($r.Code -ne 0) { Stop-Pvt "The rights of $Path could not be set (icacls ended with $($r.Code))." }
    if (Test-PvtOthers $Path) { Stop-Pvt "Somebody who is no administrator may still change $Path." }
}

function Get-PvtPrograms { return [ordered]@{ 'Read-ProvasetFacts.ps1' = $PvtReadFacts; 'Save-ProvasetFacts.ps1' = $PvtSaveFacts; 'Send-ProvasetFacts.ps1' = $PvtSendFacts } }

function ConvertTo-PvtProgram { param([string]$Text) return , [System.Text.Encoding]::ASCII.GetBytes($Text.Replace("`r`n", "`n") + "`n") }

function Test-PvtSame {
    param([byte[]]$A, [byte[]]$B)
    if ($null -eq $A -or $null -eq $B) { return $false }
    return [Convert]::ToBase64String($A) -ceq [Convert]::ToBase64String($B)
}

function Wait-PvtService {
    # Whether the SSH server runs after a start
    for ($i = 0; $i -lt 15; $i++) {
        $s = Get-PvtService
        if ($null -ne $s -and $s.Running) { return $true }
        Start-PvtPause 1
    }
    return $false
}

function Get-PvtRefusal {
    # Why this machine cannot be prepared, or nothing. Nothing is changed for it.
    $shell = Get-PvtShell
    if ($shell[0] -ne 'FullLanguage') { return "A rule on this machine limits what PowerShell scripts may do (language mode $($shell[0])), for example Smart App Control. The programs of Provaset would not run. Switch nothing off for it: this machine can be read with a recorded file." }
    if ($shell[1]) { return 'This is the 32 bit PowerShell on a 64 bit Windows. Start "Windows PowerShell" without "(x86)" in its name.' }
    if ($shell[2] -gt 5) { return 'This is PowerShell 7. Start "Windows PowerShell", with the program powershell.exe. The programs of Provaset are for that one.' }
    if (-not (Test-PvtAdministrator)) { return 'This window has no administrator rights. Click Start, type powershell, choose "Run as administrator".' }
    $policy = [string](Get-ExecutionPolicy -Scope MachinePolicy)
    if ($policy -in 'AllSigned', 'Restricted') { return "A policy of your company allows only signed scripts, or none ($policy). The scripts of Provaset are not signed yet. Nothing was changed." }
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -Property BuildNumber, ProductType -ErrorAction Stop
    if ([int]$os.ProductType -eq 2) { return 'This is a domain controller. It has no accounts of its own: the scan account would be one of the whole domain. This script does not do that.' }
    if ([int]$os.BuildNumber -lt 17763) { return "Windows brings an SSH server since Windows Server 2019 and Windows 10 version 1809. This one is older (build $($os.BuildNumber))." }
    return $null
}

function Get-PvtTraces {
    # Parts of an earlier set-up whose notes are gone
    $found = @()
    $account = Get-PvtAccount
    if ($null -ne $account -and $account.Ours) { $found += 'the account' }
    if ((Get-PvtRule $PvtRule) -ne 'none') { $found += 'the rule of the firewall' }
    if ($null -ne (Get-PvtTaskState)) { $found += 'the task' }
    $config = Get-PvtBytes (Get-PvtPlace 'config')
    if ($null -ne $config -and $PvtLatin.GetString($config).Contains('# BEGIN PROVASET')) { $found += 'the block in the settings of the SSH server' }
    return $found
}

function Get-PvtState {
    # What there is to know before the first change
    $s = @{ Notes = (Get-PvtNotes); Account = (Get-PvtAccount); Service = (Get-PvtService); Wide = (Get-PvtRule $PvtWideRule); Capability = 'none' }
    $c = @(Get-WindowsCapability -Online -Name $PvtCapability -ErrorAction SilentlyContinue)
    if ($c.Count -gt 0) { $s.Capability = [string]$c[0].State }
    # Whether somebody else uses the SSH server. After the first run the notes know it.
    $s.InUse = $null -ne $s.Service -and ($s.Service.Running -or $s.Service.Start -eq 'Auto')
    if ($null -ne $s.Notes) { $s.InUse = -not $s.Notes.only_us }
    return $s
}

function Assert-PvtFree {
    # Everything that has a name of ours has to be ours, or nothing is changed.
    param($State)
    if ($null -ne $State.Account -and -not $State.Account.Ours) { Stop-Pvt "There is an account '$PvtUser' already, and this script did not make it. Nothing was changed. If nobody needs it, remove it and start again." }
    if ($null -ne $State.Notes) { return }
    $traces = @(Get-PvtTraces)
    if ($traces.Count -gt 0) { Stop-Pvt ('Parts of an earlier set-up are there and its notes are gone: ' + [string]::Join(', ', $traces) + '. Start this script with -Undo first.') }
    foreach ($p in 'programs', 'data') {
        $path = Get-PvtPlace $p
        # An empty one that only administrators can change does no harm, for example what is left of a set-up that was stopped
        if ((Test-PvtFolder $path) -and (@(Get-PvtNames $path).Count -gt 0 -or (Test-PvtOthers $path))) { Stop-Pvt "There is a folder $path already, and this script did not make it. Nothing was changed. Look into it, and remove it if nobody needs it." }
    }
}

function Get-PvtPlan {
    param($State, [string[]]$Addresses)
    if ($null -eq $State.Service) {
        'Install the SSH server of Windows ("OpenSSH Server", an optional feature). Windows fetches it from Windows Update.'
        '     That takes 1 to 20 minutes. Windows Update or a policy can refuse it, and then nothing else is changed.'
    }
    elseif ($State.InUse) { 'Leave the SSH server as it is. It is in use here: everybody who can log in now can log in afterwards.' }
    else { 'Start the SSH server of Windows, which nobody else uses here, and let it start with Windows.' }
    if (-not $State.InUse) { "Close port 22 for everybody but the scanner (the rule '$PvtWideRule' of the firewall is switched off), and let nobody but the scan account log in over SSH." }
    "Open the port of the SSH server in the firewall for: $([string]::Join(', ', $Addresses))"
    "Make the account '$PvtUser' with a random password that nobody sees. No group, no sign-in at the screen, no remote desktop."
    "Store the public key of the scanner in $(Get-PvtPlace 'keys'). It works from the addresses above only."
    "Add one marked block to $(Get-PvtPlace 'config') for this account alone: only the key, one program, no terminal, no forwarding. Restart the SSH server. Sessions that are open can end."
    "Put three small programs into $(Get-PvtPlace 'programs'). Only administrators may change them."
    "Make the task '$PvtTaskFolder$PvtTask'. It runs as SYSTEM every four hours and after each start, reads facts about this machine and writes $(Get-PvtPlace 'data')\facts.json."
}

function Confirm-Pvt {
    # Shows what will be done and asks. False means that nothing was changed.
    param([string]$Title, [string[]]$Plan, [string]$Question)
    Write-Pvt $Title
    Write-Pvt
    $n = 0
    foreach ($p in $Plan) { if ($p.StartsWith(' ')) { Write-Pvt $p } else { $n++; Write-Pvt ('{0,3}. {1}' -f $n, $p) } }
    Write-Pvt
    if (-not $script:PvtMay) { Write-Pvt 'With -WhatIf nothing is changed.'; return $false }
    if ($script:PvtSure) { return $true }
    $answer = ''
    try { $answer = [string](Read-Host "$Question Type yes") } catch { Stop-Pvt 'Nobody can be asked in this window. Read the list above, and add -Yes when it is right.' }
    if ($answer.Trim() -eq 'yes') { return $true }
    Write-Pvt 'Nothing was changed.'
    $script:PvtCode = 1
    return $false
}

function Step-Pvt { param([string]$Text) $script:PvtStep = $Text; Write-Pvt ('- ' + $Text) }

function Install-PvtServer {
    Step-Pvt 'Installing the SSH server of Windows. This can take 20 minutes, and nothing moves on the screen'
    $again = $false
    try { $again = [bool](Add-WindowsCapability -Online -Name $PvtCapability -ErrorAction Stop).RestartNeeded }
    catch { Stop-Pvt ('Windows did not install its SSH server. Often it is Windows Update that cannot be reached, or a policy of your company that points to another source. Windows says: ' + $_.Exception.Message) }
    # It can fail without a word: learn.microsoft.com, Add-WindowsCapability
    $script:PvtWaits = $again
    if ($again) { Stop-Pvt 'Windows has to restart before its SSH server can run. Restart, and start this script again.' }
    if ($null -eq (Get-PvtService)) { Stop-Pvt 'Windows did not install its SSH server and does not say why. Look into Settings, System, Optional features. A policy of your company can be the reason.' }
}

function Set-PvtServer {
    # The one step that touches something that others may use. The new settings are tried in a file of their own, and
    # the old ones come back when the server does not start with them.
    param([string]$UsersGroup)
    $service = Get-PvtService
    $config = Get-PvtPlace 'config'
    # First this: Windows does not start a service that is disabled.
    if ($service.Start -ne 'Auto') { Set-Service -Name sshd -StartupType Automatic -ErrorAction Stop }
    if (-not (Test-PvtStarted)) {
        # At its first start the server writes its settings and makes its host keys. The firewall lets only the scanner in.
        Step-Pvt 'Starting the SSH server for the first time. It makes its host key'
        Start-Service -Name sshd -ErrorAction Stop
        if (-not (Wait-PvtService)) { Stop-Pvt 'The SSH server of Windows does not start. The event log "OpenSSH/Operational" says why.' }
    }
    $old = Get-PvtBytes $config
    if ($null -eq $old) { Stop-Pvt "The SSH server has no settings: $config is missing." }
    $copy = Get-PvtPlace 'copy'
    if ($null -eq (Get-PvtBytes $copy)) { Set-PvtBytes -Path $copy -Bytes $old }
    $text = $PvtLatin.GetString($old)
    $part = Split-PvtSettings $text
    $clean = $part[0] + $part[2]
    $notes = Get-PvtNotes
    $new = $PvtLatin.GetBytes((Add-PvtBlock -Text $clean -OnlyUs ([bool]$notes.only_us)))
    $trial = (Get-PvtPlace 'programs') + '\sshd_config.new'
    Set-PvtBytes -Path $trial -Bytes $new
    try {
        $faults = @(Find-PvtFault -Settings (Read-PvtSettings -Sshd $service.Program -File $trial -User $PvtUser) -UsersGroup $UsersGroup)
        if ($faults.Count -gt 0) { Stop-Pvt ('The settings of the SSH server do not go together with the scan account. They stay as they are. ' + [string]::Join(' ', $faults)) }
        if (-not $notes.only_us) {
            # For everybody else nothing may change
            foreach ($who in (Get-PvtMe), 'somebody-else') {
                $was = Read-PvtSettings -Sshd $service.Program -File $config -User $who
                $will = Read-PvtSettings -Sshd $service.Program -File $trial -User $who
                if ([string]::Join("`n", $was) -cne [string]::Join("`n", $will)) { Stop-Pvt 'With the new block something would change for other people who use the SSH server. The settings stay as they are.' }
            }
        }
    }
    finally { Remove-PvtFile $trial }
    if (-not (Test-PvtSame $old $new)) {
        Step-Pvt 'Writing the block for the scan account and restarting the SSH server'
        Set-PvtBytes -Path $config -Bytes $new
    }
    $good = $false
    try {
        Restart-Service -Name sshd -Force -ErrorAction Stop
        $good = Wait-PvtService
    }
    finally {
        if (-not $good) {
            Set-PvtBytes -Path $config -Bytes $old
            Start-Service -Name sshd -ErrorAction SilentlyContinue
        }
    }
    if (-not $good) { Stop-Pvt 'The SSH server did not start with the new block. Its old settings are back.' }
}

function Get-PvtMe { return [string]$env:USERNAME }

function Test-PvtStarted {
    # Whether the SSH server has ever run here. Without its settings and a host key it cannot say what counts.
    return $null -ne (Get-PvtBytes (Get-PvtPlace 'config')) -and @(Get-PvtNames (Get-PvtPlace 'ssh') | Where-Object { $_ -like 'ssh_host_*_key' }).Count -gt 0
}

function Get-PvtPort {
    # The port of the SSH server, 22 when its settings are not there yet
    param($Service)
    if ($null -eq $Service -or -not (Test-PvtStarted)) { return 22 }
    $ports = @(Get-PvtValue -Settings (Read-PvtSettings -Sshd $Service.Program -File (Get-PvtPlace 'config') -User $PvtUser) -Name 'port')
    if ($ports.Count -eq 0) { return 22 }
    return [int]$ports[0]
}

function Install-Pvt {
    $line = ConvertTo-PvtKey $Key
    $addresses = ConvertTo-PvtAddresses $From
    $state = Get-PvtState
    Assert-PvtFree $state
    $group = Get-PvtUsersGroup
    if ($null -ne $state.Service) {
        if ($state.Service.More) { Stop-Pvt "The service of the SSH server starts with options of its own ($($state.Service.More)). This script leaves such a machine alone." }
        $shell = Get-PvtSetting -Path 'SOFTWARE\OpenSSH' -Name 'DefaultShell'
        if ($shell -and $shell -notmatch '\\(cmd|powershell|pwsh)\.exe$') { Stop-Pvt "The SSH server starts everything in the shell $shell. The program of the scan account may not start there. This script leaves such a machine alone." }
        if (Test-PvtStarted) {
            $faults = @(Find-PvtFault -Before -Settings (Read-PvtSettings -Sshd $state.Service.Program -File (Get-PvtPlace 'config') -User $PvtUser) -UsersGroup $group)
            if ($faults.Count -gt 0) { Stop-Pvt ('The settings of the SSH server do not go together with the scan account. ' + [string]::Join(' ', $faults)) }
        }
        if ((Get-PvtSetting -Path 'SOFTWARE\OpenSSH' -Name 'DefaultShellCommandOption')) { Stop-Pvt 'The SSH server has an option of its own for its shell (DefaultShellCommandOption). This script leaves such a machine alone.' }
    }
    elseif (@(Get-NetTCPConnection -LocalPort 22 -State Listen -ErrorAction SilentlyContinue).Count -gt 0) { Stop-Pvt 'Another program listens on port 22, perhaps an SSH server of another maker. This script leaves such a machine alone.' }
    elseif ($state.Capability -eq 'none') { Stop-Pvt "Windows does not know the optional feature 'OpenSSH Server' ($PvtCapability). Nothing was changed." }
    # Who can write there decides who may log in. The rights in the sentence are those that the server gives the folder itself:
    # wmain_sshd.c of github.com/PowerShell/openssh-portable.
    $ssh = Get-PvtPlace 'ssh'
    if ((Test-PvtFolder $ssh) -and (Test-PvtOthers $ssh)) { Stop-Pvt "Somebody who is no administrator may change the folder $ssh, where the SSH server keeps its settings. Nothing was changed. If nobody uses that folder, this line puts it right: icacls.exe $ssh /setowner ""*S-1-5-32-544"" ; icacls.exe $ssh /inheritance:r /grant:r ""*S-1-5-18:(OI)(CI)F"" ""*S-1-5-32-544:(OI)(CI)F"" ""*S-1-5-11:(OI)(CI)RX""" }
    if (-not (Confirm-Pvt -Title "This prepares the machine for the scanner of Provaset. It will:" -Plan (Get-PvtPlan $state $addresses) -Question 'Do all of this?')) { return }

    $programs = Get-PvtPlace 'programs'
    if ($null -eq $state.Notes) {
        Step-Pvt 'Writing down how the machine is now'
        if (-not (Test-PvtFolder $programs)) { New-PvtFolder $programs }
        if (@(Get-PvtNames $programs).Count -gt 0 -or (Test-PvtOthers $programs)) { Stop-Pvt "Somebody else uses $programs." }
        $start = 'none'; $running = $false
        if ($null -ne $state.Service) { $start = $state.Service.Start; $running = $state.Service.Running }
        Save-PvtNotes ([ordered]@{ form = 1; service = $start; running = $running; wide_rule = $state.Wide; only_us = (-not $state.InUse)
                ssh_folder = (Test-PvtFolder (Get-PvtPlace 'ssh')); ssh_names = [string]::Join('|', @(Get-PvtNames (Get-PvtPlace 'ssh'))); config = ($null -ne (Get-PvtBytes (Get-PvtPlace 'config'))); account = '' })
    }
    $notes = Get-PvtNotes

    if ($null -eq $state.Service) {
        try { Install-PvtServer }
        catch {
            # Nothing else has happened yet. So the notes go too, unless the server comes with the next restart of Windows.
            if ($null -eq $state.Notes -and -not $script:PvtWaits -and $null -eq (Get-PvtService)) {
                Remove-PvtFile (Get-PvtPlace 'notes')
                if (Remove-PvtFolder $programs) { $script:PvtStep = '' }
            }
            throw
        }
    }

    if ($notes.only_us) {
        Step-Pvt 'Closing port 22 for everybody but the scanner'
        if ((Get-PvtRule $PvtWideRule) -eq 'True') { Disable-NetFirewallRule -Name $PvtWideRule -ErrorAction Stop }
    }
    $port = Get-PvtPort (Get-PvtService)
    if ((Get-PvtRule $PvtRule) -ne 'none') { Remove-NetFirewallRule -Name $PvtRule -ErrorAction Stop }
    [void](New-NetFirewallRule -Name $PvtRule -DisplayName 'Provaset: SSH from the scanner' -Description 'Made by Prepare-ProvasetTarget.ps1, which removes it with -Undo' -Enabled True -Direction Inbound -Action Allow -Protocol TCP -LocalPort $port -RemoteAddress $addresses -Profile Any -ErrorAction Stop)

    $account = Get-PvtAccount
    if ($null -eq $account) {
        Step-Pvt "Making the account '$PvtUser'"
        $password = New-PvtPassword
        try { [void](New-LocalUser -Name $PvtUser -Password $password -Description $PvtMark -FullName 'Provaset scanner' -PasswordNeverExpires -UserMayNotChangePassword -AccountNeverExpires -ErrorAction Stop) }
        finally { $password.Dispose() }
        $account = Get-PvtAccount
    }
    $notes.account = $account.Sid
    Save-PvtNotes $notes
    if (-not $account.Enabled) { Stop-Pvt "The account '$PvtUser' is switched off. Somebody did that, so this script does not switch it on. -Undo removes it." }
    if ($group) {
        $id = @(Get-LocalGroup -ErrorAction Stop | Where-Object { $_.Name -eq $group })[0].SID
        if (@(Get-PvtGroups $account.Sid) -notcontains [string]$id) { Add-LocalGroupMember -SID $id -Member $PvtUser -ErrorAction Stop }
    }
    $script:PvtDeniedWell = Set-PvtDenied -Sid $account.Sid -Denied $true
    if (-not $script:PvtDeniedWell) { Write-Pvt '  Windows did not take the ban on signing in at the screen. Nobody knows the password, so nobody can do it all the same.' }

    Step-Pvt "Writing the programs to $programs"
    # First the rights of the folder: a file gets them when it is made.
    Grant-PvtRights -Path $programs -Reader $account.Sid -Folder
    foreach ($n in (Get-PvtPrograms).Keys) { Set-PvtBytes -Path "$programs\$n" -Bytes (ConvertTo-PvtProgram (Get-PvtPrograms)[$n]) }

    Step-Pvt 'Storing the public key of the scanner'
    $keys = Get-PvtPlace 'keys'
    if (-not (Test-PvtFolder (Get-PvtPlace 'ssh'))) { Set-PvtServer -UsersGroup $group }
    Set-PvtBytes -Path $keys -Bytes ([System.Text.Encoding]::ASCII.GetBytes('restrict,from="' + [string]::Join(',', $addresses) + '" ' + $line + " provaset-scanner`n"))
    Grant-PvtRights -Path $keys
    Set-PvtServer -UsersGroup $group

    Step-Pvt "Making the task '$PvtTaskFolder$PvtTask'"
    $data = Get-PvtPlace 'data'
    if (-not (Test-PvtFolder $data)) {
        New-PvtFolder $data
        if (@(Get-PvtNames $data).Count -gt 0 -or (Test-PvtOthers $data)) { Stop-Pvt "Somebody else uses $data." }
    }
    Grant-PvtRights -Path $data -Reader $account.Sid -Folder
    [void](Register-ScheduledTask -TaskPath $PvtTaskFolder -TaskName $PvtTask -Xml (Get-PvtTaskText) -Force -ErrorAction Stop)
    Step-Pvt 'Reading the facts for the first time. This takes a minute, sometimes five'
    foreach ($n in 'facts.json', 'facts.error') { Remove-PvtFile "$data\$n" }
    Start-ScheduledTask -TaskPath $PvtTaskFolder -TaskName $PvtTask -ErrorAction Stop
    for ($i = 0; $i -lt 150 -and $null -eq (Get-PvtBytes "$data\facts.json") -and $null -eq (Get-PvtBytes "$data\facts.error"); $i++) { Start-PvtPause 2 }

    Write-Pvt
    $script:PvtStep = 'checking the result'
    if (Test-Pvt) {
        Write-Pvt
        Write-Pvt 'Done. The scanner can read this machine now. Add it there as a Windows machine, and compare the host key above.'
        Write-Pvt 'To take everything back: start this script with -Undo. So keep the file, or get it again from the console.'
    }
    else { $script:PvtCode = 2; Write-Pvt; Write-Pvt 'Not everything is right: see the lines with BAD. -Undo takes everything back.' }
}

# --- check --------------------------------------------------------------------------------

function Write-PvtPoint { param([bool]$Good, [string]$Right, [string]$Wrong) if ($Good) { Write-Pvt "  ok   $Right" } else { $script:PvtBad++; Write-Pvt "  BAD  $Wrong" } }

function Test-Pvt {
    # Says what is right and what is not. Changes nothing.
    $script:PvtBad = 0
    $programs = Get-PvtPlace 'programs'
    $data = Get-PvtPlace 'data'
    $service = Get-PvtService
    Write-PvtPoint ($null -ne $service -and $service.Running -and $service.Start -eq 'Auto') 'The SSH server runs, and starts with Windows' 'The SSH server does not run, or does not start with Windows'
    $account = Get-PvtAccount
    Write-PvtPoint ($null -ne $account -and $account.Ours -and $account.Enabled) "The account '$PvtUser' is there" "The account '$PvtUser' is missing, is switched off, or is not ours"
    if ($null -ne $account) {
        $groups = @(Get-PvtGroups $account.Sid)
        if ($groups -contains "?$PvtAdministrators") { Write-Pvt '  ?    Windows does not list its administrators, so nobody knows whether the account is one of them. Look into the group by hand' }
        else { Write-PvtPoint ($groups -notcontains $PvtAdministrators) 'It is no administrator' 'It is an ADMINISTRATOR. Take it out of that group at once, or start this script with -Undo' }
        $denied = Read-PvtDenied
        if ($null -eq $denied) { Write-Pvt '  ?    Whether it may sign in at the screen is not known. Nobody knows its password' }
        elseif (@($PvtDenials | Where-Object { $denied[$_] -notcontains "*$($account.Sid)" -and $denied[$_] -notcontains $PvtUser }).Count -eq 0) { Write-Pvt '  ok   It may not sign in at the screen or over remote desktop' }
        else { Write-Pvt '  ?    Windows does not forbid it to sign in at the screen. A policy of your company may set this list itself. Nobody knows its password' }
    }
    if ($null -ne $service) {
        $faults = @('The settings of the SSH server cannot be read')
        try { $faults = @(Find-PvtFault -Settings (Read-PvtSettings -Sshd $service.Program -File (Get-PvtPlace 'config') -User $PvtUser) -UsersGroup (Get-PvtUsersGroup)) } catch { $faults = @($_.Exception.Message) }
        Write-PvtPoint ($faults.Count -eq 0) 'The SSH server gives it one program, and no terminal, no forwarding, no password' ([string]::Join(' ', $faults))
    }
    $bytes = Get-PvtBytes (Get-PvtPlace 'keys')
    $keyLines = @(); if ($null -ne $bytes) { $keyLines = @([System.Text.Encoding]::ASCII.GetString($bytes) -split '\r?\n' | Where-Object { $_ -and -not $_.StartsWith('#') }) }
    $fromText = ''; if ($keyLines.Count -eq 1 -and $keyLines[0] -match '^restrict,from="([^"]+)" ') { $fromText = $Matches[1] }
    Write-PvtPoint ($fromText -ne '') "One key may log in, from $fromText" 'The list of keys of the account is missing or was changed'
    Write-PvtPoint ((Get-PvtRule $PvtRule) -eq 'True') 'The firewall lets the scanner in' 'The rule of the firewall for the scanner is missing or switched off'
    foreach ($p in @($programs, 'the programs'), @((Get-PvtPlace 'config'), 'the settings of the SSH server'), @((Get-PvtPlace 'keys'), 'the list of keys'), @($data, 'the file with the facts')) {
        $open = $true
        try { $open = Test-PvtOthers $p[0] } catch { $open = $true }
        Write-PvtPoint (-not $open) "Only administrators may change $($p[1])" "Somebody who is no administrator may change $($p[1]), or it is missing: $($p[0])"
    }
    $changed = @((Get-PvtPrograms).Keys | Where-Object { -not (Test-PvtSame (Get-PvtBytes "$programs\$_") (ConvertTo-PvtProgram (Get-PvtPrograms)[$_])) })
    Write-PvtPoint ($changed.Count -eq 0) 'The three programs are those of this script' ('These programs are missing, or from another version: ' + [string]::Join(', ', $changed) + '. Start this script again with -Key and -From')
    $task = Get-PvtTaskState
    Write-PvtPoint ($null -ne $task -and $task.System) 'The task is there and runs as SYSTEM' 'The task is missing, or does not run as SYSTEM'
    $facts = Get-PvtBytes "$data\facts.json"
    $when = $null
    if ($null -ne $facts -and [System.Text.Encoding]::ASCII.GetString($facts) -match '"collected_at": "([0-9TZ:-]{20})"') { $when = [datetime]::ParseExact($Matches[1], "yyyy-MM-dd'T'HH:mm:ss'Z'", [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal') }
    $why = 'it has not run yet, or still runs. Wait five minutes and try -Check'
    $failure = Get-PvtBytes "$data\facts.error"
    if ($null -ne $failure) { $why = 'the reading failed with the word ' + [System.Text.Encoding]::ASCII.GetString($failure) }
    elseif ($null -ne $task -and -not $task.Running -and $task.Last -notin 0, 267009, 267011) { $why = "the task ended with the number $($task.Last)" } # it runs, it has not run yet: learn.microsoft.com, Task Scheduler Error and Success Constants
    if ($null -eq $when) { Write-PvtPoint $false '' "There are no facts: $why" }
    else { Write-PvtPoint (([datetime]::UtcNow - $when).TotalHours -lt 26) "The facts are from $($when.ToLocalTime())" "The facts are from $($when.ToLocalTime()), which is too old: $why" }
    if ($null -ne $service) {
        Write-Pvt
        Write-Pvt '  The host key of this machine. Compare it with the one that the scanner shows:'
        $tool = $service.Program.Substring(0, $service.Program.LastIndexOf('\')) + '\ssh-keygen.exe'
        foreach ($n in @(Get-PvtNames (Get-PvtPlace 'ssh') | Where-Object { $_ -like 'ssh_host_*_key.pub' } | Sort-Object)) {
            $r = Invoke-PvtProgram -Program $tool -Arguments '-l', '-f', ((Get-PvtPlace 'ssh') + "\$n")
            if ($r.Code -eq 0 -and [string]$r.Lines[0] -match '(SHA256:[A-Za-z0-9+/]{43}).*\(([A-Z0-9]+)\)$') { Write-Pvt ('    {0,-8} {1}' -f $Matches[2], $Matches[1]) }
        }
    }
    return $script:PvtBad -eq 0
}

# --- undo ---------------------------------------------------------------------------------

function Uninstall-Pvt {
    $notes = Get-PvtNotes
    $account = Get-PvtAccount
    $traces = @(Get-PvtTraces)
    $folders = @('data', 'programs' | Where-Object { (Test-PvtFolder (Get-PvtPlace $_)) -and @(Get-PvtNames (Get-PvtPlace $_)).Count -eq 0 })
    if ($null -eq $notes -and $traces.Count -eq 0 -and $folders.Count -eq 0) { Write-Pvt 'Nothing of Provaset is set up here. Nothing to do.'; return }
    $fresh = $null -ne $notes -and $notes.service -eq 'none'
    $plan = @(
        "Remove the task, the programs, the facts, the key, the rule of the firewall, and the block in the settings of the SSH server"
        "Remove the account '$PvtUser' and its folder below C:\Users"
    )
    if ($fresh) { $plan += 'Remove the SSH server of Windows, its settings and its host keys, because this script installed it' }
    elseif ($null -ne $notes -and $notes.only_us) { $plan += "Put the SSH server back to how it was: start type $($notes.service), running: $($notes.running)" }
    else { $plan += 'Restart the SSH server. Sessions that are open can end' }
    if (-not (Confirm-Pvt -Title 'This takes back what this script did. It will:' -Plan $plan -Question 'Do all of this?')) { return }
    $stays = @()

    Step-Pvt 'Removing the task'
    if ($null -ne (Get-PvtTaskState)) {
        Stop-ScheduledTask -TaskPath $PvtTaskFolder -TaskName $PvtTask -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskPath $PvtTaskFolder -TaskName $PvtTask -Confirm:$false -ErrorAction Stop
        try { Remove-PvtTaskFolder } catch { $stays += 'the empty folder "Provaset" in the Task Scheduler' }
    }

    Step-Pvt 'Taking the scan account out of the SSH server'
    $config = Get-PvtPlace 'config'
    $service = Get-PvtService
    $old = Get-PvtBytes $config
    if ($null -ne $old -and -not $fresh) {
        $part = Split-PvtSettings ($PvtLatin.GetString($old))
        if ($part[1]) {
            $new = $PvtLatin.GetBytes($part[0] + $part[2])
            Set-PvtBytes -Path $config -Bytes $new
            $good = $true
            if ($null -ne $service -and $service.Running) {
                $good = $false
                try { Restart-Service -Name sshd -Force -ErrorAction Stop; $good = Wait-PvtService }
                finally { if (-not $good) { Set-PvtBytes -Path $config -Bytes $old; Start-Service -Name sshd -ErrorAction SilentlyContinue } }
            }
            if (-not $good) { Stop-Pvt "The SSH server does not start without the block of Provaset. It is back in $config. Look at that file by hand." }
            $copy = Get-PvtBytes (Get-PvtPlace 'copy')
            if ($null -ne $copy -and $notes.config -and -not (Test-PvtSame $copy $new)) { $stays += "changes in $config that somebody made after the set-up" }
        }
    }
    Remove-PvtFile (Get-PvtPlace 'keys')
    if ((Get-PvtRule $PvtRule) -ne 'none') { Remove-NetFirewallRule -Name $PvtRule -ErrorAction Stop }

    if ($null -ne $notes -and $notes.only_us) {
        Step-Pvt 'Putting the SSH server back to how it was'
        if (-not $notes.running -and $null -ne $service -and $service.Running) { Stop-Service -Name sshd -Force -ErrorAction Stop }
        if ($fresh) {
            if ($null -ne $service) {
                $again = [bool](Remove-WindowsCapability -Online -Name $PvtCapability -ErrorAction Stop).RestartNeeded
                if ($again) { $stays += 'parts of the SSH server until the next restart of Windows' }
            }
            if ((Get-PvtRule $PvtWideRule) -ne 'none') { Remove-NetFirewallRule -Name $PvtWideRule -ErrorAction Stop }
        }
        else {
            $type = @{ Auto = 'Automatic'; Manual = 'Manual'; Disabled = 'Disabled' }[[string]$notes.service]
            if ($type -and $null -ne $service) { Set-Service -Name sshd -StartupType $type -ErrorAction Stop }
            if ($notes.wide_rule -eq 'True' -and (Get-PvtRule $PvtWideRule) -eq 'False') { Enable-NetFirewallRule -Name $PvtWideRule -ErrorAction Stop }
        }
        $ssh = Get-PvtPlace 'ssh'
        if (-not $notes.config) { Remove-PvtFile $config }
        # What the server made at its first start, and nothing that was there before
        $had = @([string]$notes.ssh_names -split '\|')
        foreach ($n in @(Get-PvtNames $ssh | Where-Object { $_ -match '^(ssh_host_[a-z0-9]+_key(\.pub)?|sshd\.pid)$' -and $had -notcontains $_ })) { Remove-PvtFile "$ssh\$n" }
        if ($had -notcontains 'logs' -and -not (Remove-PvtFolder "$ssh\logs")) { $stays += "the logs of the SSH server in $ssh\logs" }
        if (-not $notes.ssh_folder -and -not (Remove-PvtFolder $ssh)) { $stays += "the folder $ssh, because it holds something that this script does not know" }
    }

    # When somebody has removed the account by hand, its number still stands in the notes.
    $sid = ''
    if ($null -ne $account -and $account.Ours) { $sid = $account.Sid } elseif ($null -eq $account -and $null -ne $notes) { $sid = [string]$notes.account }
    if ($sid) {
        Step-Pvt "Removing the account '$PvtUser'"
        if (-not (Set-PvtDenied -Sid $sid -Denied $false)) { $stays += 'the number of the account in the lists of who may not sign in. It means nobody any more' }
        try { Get-CimInstance -ClassName Win32_UserProfile -Filter "SID='$sid'" -ErrorAction Stop | Remove-CimInstance -ErrorAction Stop }
        catch { $stays += "the folder of the account below C:\Users. It holds nothing but what Windows puts there" }
        if ($null -ne $account) { Remove-LocalUser -SID $sid -ErrorAction Stop }
    }

    Step-Pvt 'Removing the files'
    Clear-PvtRights
    # The notes go last: until then -Undo can be started again.
    $files = [ordered]@{ data = @('facts.json', 'facts.new', 'facts.error'); programs = @((Get-PvtPrograms).Keys) + 'sshd_config.new', 'sshd_config.before', 'before.json' }
    foreach ($p in $files.Keys) {
        $path = Get-PvtPlace $p
        foreach ($n in $files[$p]) { Remove-PvtFile "$path\$n" }
        if (-not (Remove-PvtFolder $path)) { $stays += "the folder $path, because it holds something that this script does not know" }
    }
    $stays += 'lines in the event log of Windows, which nobody should remove'
    if ($null -eq $notes) { $stays += 'the SSH server as it is now. The notes about how it was are gone' }
    Write-Pvt
    Write-Pvt 'Done. The scanner can no longer log in here. What stays:'
    foreach ($s in $stays) { Write-Pvt "  - $s" }
}

# --- start --------------------------------------------------------------------------------

$script:PvtCode = 0
$script:PvtStep = ''
$script:PvtWaits = $false
$script:PvtSure = [bool]$Yes
$script:PvtMay = $PSCmdlet.ShouldProcess('this machine', 'prepare it for the scanner of Provaset')
try {
    if ($Check -and $Undo) { Stop-Pvt '-Check and -Undo do not go together.' }
    if (($Check -or $Undo) -and ($Key -or $From)) { Stop-Pvt '-Key and -From are for the set-up only.' }
    $reason = Get-PvtRefusal
    if ($reason) { Stop-Pvt $reason }
    if ($Check) {
        if ($null -eq (Get-PvtNotes) -and @(Get-PvtTraces).Count -eq 0) { Write-Pvt 'Nothing of Provaset is set up here.'; $script:PvtCode = 3 }
        elseif (Test-Pvt) { Write-Pvt; Write-Pvt 'Everything is right.' }
        else { Write-Pvt; Write-Pvt "$script:PvtBad of these points are wrong."; $script:PvtCode = 3 }
    }
    elseif ($Undo) { Uninstall-Pvt }
    else {
        if (-not $Key) { Stop-Pvt "-Key is missing: the public key of the scanner, in single quotation marks. The console shows the whole line." }
        Install-Pvt
    }
}
catch {
    Write-Pvt
    if ($script:PvtStep) { Write-Pvt "STOPPED at this step: $script:PvtStep" } else { Write-Pvt 'STOPPED. Nothing was changed.' }
    Write-Pvt "Reason: $($_.Exception.Message)"
    if ($script:PvtStep -and -not $Undo) { Write-Pvt 'What was done until here can be taken back: start this script with -Undo.' }
    if ($script:PvtStep -and $Undo) { Write-Pvt 'Start this script with -Undo once more when the reason is gone.' }
    $script:PvtCode = 2
}
exit $script:PvtCode
