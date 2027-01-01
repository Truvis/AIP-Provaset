# Stands in for a Windows machine. Loaded behind the reader part of a script, so that its
# functions replace the ones that touch the machine. The answers come from the JSON file in
# PVS_MACHINE. They are written after Microsoft's documentation and were not recorded.
$script:Machine = Get-Content -LiteralPath $env:PVS_MACHINE -Raw | ConvertFrom-Json -AsHashtable
$env:COMPUTERNAME = 'PVS-HOST-77'; $env:USERNAME = 'erika.mustermann'; $env:USERDOMAIN = 'EXAMPLECORP'; $env:USERDNSDOMAIN = 'corp.example.org'
if ($Machine['names']) { foreach ($k in $Machine.names.Keys) { Set-Item "env:$k" $Machine.names[$k] } }

# What the commands for the management interface of Windows raise: a CimException without a number of its own.
# The number is in the id and the kind in the category. Source: github.com/PowerShell/MMI, CimException.cs, and
# github.com/PowerShell/PowerShell, CimWriteError.cs.
function New-CimError {
    param([string]$Id, [string]$Category)
    return [System.Management.Automation.ErrorRecord]::new([Microsoft.Management.Infrastructure.CimException]::new("PVS-MARKER-7431 $env:USERNAME"), $Id, $Category, $null)
}
function Stop-Refused { throw [System.UnauthorizedAccessException]::new("Access to the path 'C:\Users\$env:USERNAME' is denied.") }

function Open-PvsKey {
    # The keys of people stand in the file as USERS\<number of the account>\...
    param([string]$Path, [switch]$Users)
    if ($Users) { $Path = ('USERS\' + $Path).TrimEnd('\') }
    if (@($Machine['refused_keys']) -contains $Path) { throw [System.Security.SecurityException]::new("Requested registry access is not allowed for $env:USERNAME") }
    if (@($Machine['broken_keys']) -contains $Path) { throw [System.IO.IOException]::new("PVS-MARKER-7431 $Path") }
    $values = $Machine.registry[$Path]
    if ($null -eq $values -and @($Machine.registry.Keys | Where-Object { $_.StartsWith($Path + '\') }).Count -gt 0) { $values = @{} }
    if ($null -eq $values -and $Path -eq 'USERS') { $values = @{} }
    if ($null -eq $values) { return $null }
    $key = [pscustomobject]@{ Values = $values; SubKeyCount = [int]$values['(keys)'] }
    # The registry returns a number of 32 bits with a sign, a longer one as text or as a list.
    $key | Add-Member ScriptMethod GetValue {
        param($Name, $Default)
        $v = $this.Values[$Name]
        if ($null -eq $v) { return $Default }
        if ($v -is [long]) { if ($v -gt 2147483647) { return [int]($v - 4294967296) } else { return [int]$v } }
        return $v
    }
    $key | Add-Member NoteProperty Below @($Machine.registry.Keys | Where-Object { $_.StartsWith($Path + '\') } | ForEach-Object { $_.Substring($Path.Length + 1).Split('\')[0] } | Sort-Object -Unique)
    $key | Add-Member ScriptMethod GetSubKeyNames { return $this.Below }
    $key | Add-Member ScriptMethod GetValueNames { return @($this.Values.Keys | Where-Object { $_ -ne '(keys)' }) }
    $key | Add-Member ScriptMethod Close { }
    return $key
}
function Get-PvsFileVersion {
    param([string]$Path)
    $v = $Machine.files[$Path]
    if ($v -eq 'refused') { Stop-Refused }
    if ($null -eq $v) { throw [System.IO.FileNotFoundException]::new($Path) }
    return $v
}
function Test-PvsOpen {
    param([string]$Path)
    if ($Machine.files[$Path] -eq 'refused') { Stop-Refused }
    if ($null -eq $Machine.files[$Path]) { throw [System.IO.DirectoryNotFoundException]::new($Path) }
}
function Get-PvsLines {
    param([string]$Path)
    if ($Machine.files[$Path] -eq 'refused') { Stop-Refused }
    if ($null -eq $Machine.files[$Path]) { throw [System.IO.FileNotFoundException]::new($Path) }
    return $Machine.files[$Path]
}
function Get-PvsPlace {
    param([string]$Name)
    return @{ system = 'C:\Windows\system32'; programs = 'C:\Program Files'; data = 'C:\ProgramData'; windows = 'C:\Windows'; system32 = 'C:\Windows\SysWOW64'; shared = 'C:\Program Files\Common Files'; shared32 = 'C:\Program Files (x86)\Common Files' }[$Name]
}
function Test-PvsLocalDisk { param([string]$Root) return $Root -in 'C:\', 'D:\' }
function Get-PvsFolderNames {
    # Folders and files are what the paths of the file say
    param([string]$Path, [switch]$Files)
    if ($Machine.files[$Path] -eq 'refused') { Stop-Refused }
    $below = @($Machine.files.Keys | Where-Object { $_.StartsWith($Path + '\', 'OrdinalIgnoreCase') } | ForEach-Object { $_.Substring($Path.Length + 1) })
    if ($Files) { return @($below | Where-Object { -not $_.Contains('\') }) }
    return @($below | Where-Object { $_.Contains('\') } | ForEach-Object { $_.Split('\')[0] } | Sort-Object -Unique)
}
function Get-PvsFileDescription { param([string]$Path) return $Machine['descriptions'][$Path] }
function Stop-NoCommand { param([string]$Name) throw [System.Management.Automation.CommandNotFoundException]::new("The term '$Name' is not recognized for $env:USERNAME") }
function Get-MpComputerStatus {
    [CmdletBinding()] param()
    if ($null -eq $Machine['defender']) { Stop-NoCommand 'Get-MpComputerStatus' }
    $v = Get-Answer 'defender' $PSCmdlet
    [pscustomobject]@{ AMEngineVersion = $v.engine; AMProductVersion = $v.platform; AMServiceEnabled = $v.on; ComputerID = 'PVS-MARKER-7431' }
}
function Get-AppxPackage {
    [CmdletBinding()] param([string]$Name)
    if ($Name -ne 'Microsoft.DesktopAppInstaller') { throw "the script asks for the app $Name" }
    if ($null -eq $Machine['app_installer']) { return }
    foreach ($v in $Machine.app_installer) { [pscustomobject]@{ Name = $Name; Version = $v; InstallLocation = 'PVS-MARKER-7431' } }
}
function Get-PvsAccount { return $Machine.account }
function Get-PvsShell { return @($Machine.shell) }
function Get-PvsSids { param([switch]$Unused) if ($Unused) { return @($Machine.sids_unused) } return @($Machine.sids) }
function Get-PvsAgentRestart {
    if ('refused' -eq $Machine['agent']) { throw [System.Runtime.InteropServices.COMException]::new("PVS-MARKER-7431 $env:USERNAME", -2147024891) }
    if ($null -eq $Machine['agent']) { throw [System.Runtime.InteropServices.COMException]::new("PVS-MARKER-7431 $env:USERNAME", -2147023838) }
    return $Machine.agent
}

function Get-Answer {
    param([string]$Name, $Asked)
    $v = $Machine[$Name]
    if ($v -eq 'refused') { $Asked.WriteError((New-CimError 'HRESULT 0x80041003' 'PermissionDenied')); return }
    if ($null -eq $v) { $Asked.WriteError((New-CimError 'HRESULT 0x80041010' 'MetadataError')); return }
    return , $v
}
function Get-CimInstance {
    [CmdletBinding()] param([string]$ClassName, [string]$Namespace, [string]$Filter, [string[]]$Property, [uint32]$OperationTimeoutSec)
    # Only what was asked for is filled in, and the key of the class, which holds the name of the computer.
    if ($OperationTimeoutSec -lt 1) { throw 'the script asks without a limit of time' }
    if ($ClassName -eq 'Win32_QuickFixEngineering') {
        if ("$Property" -ne 'HotFixID InstalledOn') { throw "the script asks for $Property" }
        foreach ($u in (Get-Answer 'updates' $PSCmdlet)) {
            $fix = [pscustomobject]@{ HotFixID = $u.HotFixID; InstalledBy = $null; CSName = $env:COMPUTERNAME; CimInstanceProperties = @{ InstalledOn = [pscustomobject]@{ Value = $u.InstalledOn } } }
            # PowerShell adds this property to the class (Types.ps1xml). It fails for a day that comes before the month.
            $fix | Add-Member ScriptProperty InstalledOn { [datetime]::Parse($this.CimInstanceProperties['InstalledOn'].Value, [System.Globalization.DateTimeFormatInfo]::new()) }
            $fix
        }
    }
    elseif ($ClassName -eq 'Win32_OperatingSystem') {
        if ("$Property" -ne 'LastBootUpTime') { throw "the script asks for $Property" }
        $boot = Get-Answer 'boot' $PSCmdlet
        [pscustomobject]@{ LastBootUpTime = [datetime]::Parse($boot, [cultureinfo]::InvariantCulture); CSName = $env:COMPUTERNAME; RegisteredUser = $null; SerialNumber = $null }
    }
    elseif ($ClassName -eq 'MSFT_VSInstance' -and $Namespace -eq 'root/cimv2/vs') {
        if ("$Property" -ne 'Version') { throw "the script asks for $Property" }
        if ($null -eq $Machine['visual_studio']) { $PSCmdlet.WriteError((New-CimError 'HRESULT 0x8004100e' 'MetadataError')); return }
        foreach ($v in $Machine.visual_studio) { [pscustomobject]@{ Version = $v; InstallLocation = 'PVS-MARKER-7431' } }
    }
    elseif ($ClassName -eq 'Win32_UserAccount') {
        if ("$Property" -ne 'SID Description' -or $Filter -ne "LocalAccount=TRUE AND Name='provaset'") { throw "the script asks for $Property, $Filter" }
        $account = Get-Answer 'scan_account' $PSCmdlet
        if ($account) { [pscustomobject]@{ SID = $account.sid; Description = $account.about; Name = 'provaset'; Domain = $env:COMPUTERNAME; FullName = 'PVS-MARKER-7431' } }
    }
    else { throw "the script asks for $ClassName" }
}
function Get-WinEvent {
    [CmdletBinding()] param([string]$LogName, [string]$FilterXPath, [long]$MaxEvents)
    if ($LogName -ne 'System' -or $FilterXPath -notmatch 'Kernel-General.*EventID=12\D' -or $MaxEvents -ne 1) { throw 'the script asks for other events' }
    $v = $Machine['started']
    if ($v -eq 'refused') { Stop-Refused }
    if ($null -eq $v) { $PSCmdlet.WriteError([System.Management.Automation.ErrorRecord]::new([System.Exception]::new('No events were found that match the specified selection criteria.'), 'NoMatchingEventsFound', 'ObjectNotFound', $null)); return }
    $xml = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Kernel-General' Guid='{a68ca8b7-004f-d7b6-a698-07e2de0f1f5d}'/><EventID>12</EventID><Computer>$env:COMPUTERNAME</Computer><Security UserID='S-1-5-18'/></System><EventData>"
    foreach ($k in $v.Keys) { $xml += "<Data Name='$k'>$($v[$k])</Data>" }
    $event12 = [pscustomobject]@{ Id = 12; MachineName = $env:COMPUTERNAME; Text = "$xml</EventData></Event>" }
    $event12 | Add-Member ScriptMethod ToXml { return $this.Text }
    return $event12
}
function Get-Service {
    [CmdletBinding()] param([string]$Name)
    $v = $Machine.services[$Name]
    if ($null -eq $v) { $PSCmdlet.WriteError([System.Management.Automation.ErrorRecord]::new([System.InvalidOperationException]::new("Cannot find any service with service name '$Name' for $env:USERNAME."), 'NoServiceFoundForGivenName', 'ObjectNotFound', $Name)); return }
    [pscustomobject]@{ Name = $Name; Status = $v }
}
function Get-NetTCPConnection { [CmdletBinding()] param([string]$State) foreach ($a in (Get-Answer 'tcp' $PSCmdlet)) { [pscustomobject]@{ LocalAddress = $a[0]; LocalPort = [uint16]$a[1]; OwningProcess = 4 } } }
function Get-NetUDPEndpoint { [CmdletBinding()] param() foreach ($a in (Get-Answer 'udp' $PSCmdlet)) { [pscustomobject]@{ LocalAddress = $a[0]; LocalPort = [uint16]$a[1] } } }
function Get-SmbServerConfiguration { [CmdletBinding()] param() [void](Get-Answer 'smb' $PSCmdlet); [pscustomobject]@{ EnableSMB1Protocol = $false; AuditSmb1Access = $false; ServerName = $env:COMPUTERNAME } }
function Get-SecureBootUEFI {
    [CmdletBinding()] param([string]$Name)
    $v = $Machine['dbx']
    if ($null -eq $v) { throw [System.PlatformNotSupportedException]::new('Cmdlet not supported on this platform.') }
    if ($v -eq 'refused') { Stop-Refused }
    [pscustomobject]@{ Name = $Name; Bytes = [System.Text.Encoding]::ASCII.GetBytes($v) }
}
function Get-ScheduledTask {
    [CmdletBinding()] param([string]$TaskPath)
    $v = $Machine['task']
    if ($v -eq 'refused' -or $v -eq 'broken') { [void](Get-Answer $(if ($v -eq 'refused') { 'task' } else { 'no such answer' }) $PSCmdlet); return }
    if ($null -eq $v) { $PSCmdlet.WriteError((New-CimError 'CmdletizationQuery_NotFound_TaskPath' 'ObjectNotFound')); return }
    [pscustomobject]@{ TaskName = 'PVS-MARKER-7431'; Principal = [pscustomobject]@{ UserId = $v }; Author = $env:USERNAME }
}
function Get-Acl {
    [CmdletBinding()] param([string]$LiteralPath)
    $v = $Machine.acl[$LiteralPath]
    if ($v -eq 'refused') { Stop-Refused }
    if ($null -eq $v) { throw [System.Management.Automation.ItemNotFoundException]::new("Cannot find path '$LiteralPath' because it does not exist.") }
    $acl = [pscustomobject]@{ Data = $v }
    $acl | Add-Member ScriptMethod GetOwner { param($Kind) [pscustomobject]@{ Value = $this.Data.owner } }
    $acl | Add-Member ScriptMethod GetAccessRules {
        param($Explicit, $Inherited, $Kind)
        foreach ($r in $this.Data.rules) { [pscustomobject]@{ AccessControlType = $r[0]; IdentityReference = [pscustomobject]@{ Value = $r[1] }; FileSystemRights = [int]$r[2] } }
    }
    return $acl
}
# A machine can have a flaw that lets a secret through every form, to see the last look at work.
if ($Machine['leak']) { function Read-PvsSmbSettings { return New-PvsAnswer 'ok' ('password=' + $Machine.leak) } }
