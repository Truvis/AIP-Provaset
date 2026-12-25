# Stands in for a Windows machine. Loaded behind the reader part of a script, so that its
# functions replace the ones that touch the machine. The answers come from the JSON file in
# PVS_MACHINE. They are written after Microsoft's documentation and were not recorded.
$script:Machine = Get-Content -LiteralPath $env:PVS_MACHINE -Raw | ConvertFrom-Json -AsHashtable
$env:COMPUTERNAME = 'PVS-HOST-77'; $env:USERNAME = 'erika.mustermann'; $env:USERDOMAIN = 'EXAMPLECORP'; $env:USERDNSDOMAIN = 'corp.example.org'
if ($Machine['names']) { foreach ($k in $Machine.names.Keys) { Set-Item "env:$k" $Machine.names[$k] } }

function Stop-Refused { throw [System.UnauthorizedAccessException]::new("Access to the path 'C:\Users\$env:USERNAME' is denied.") }

function Open-PvsKey {
    param([string]$Path)
    if (@($Machine['refused_keys']) -contains $Path) { throw [System.Security.SecurityException]::new("Requested registry access is not allowed for $env:USERNAME") }
    $values = $Machine.registry[$Path]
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
function Get-PvsPlace { param([string]$Name) return @{ system = 'C:\Windows\system32'; programs = 'C:\Program Files'; data = 'C:\ProgramData' }[$Name] }
function Get-PvsAccount { return $Machine.account }

function Get-Answer {
    param([string]$Name)
    $v = $Machine[$Name]
    if ($v -eq 'refused') { Stop-Refused }
    if ($null -eq $v) { throw [System.InvalidOperationException]::new("no answer of the kind $Name for $env:USERNAME") }
    return $v
}
function Get-CimInstance {
    [CmdletBinding()] param([string]$ClassName)
    if ($ClassName -eq 'Win32_QuickFixEngineering') {
        foreach ($u in (Get-Answer 'updates')) {
            $on = $u.InstalledOn
            if ($u['as_date']) { $on = [datetime]::ParseExact($on, 'yyyy-MM-dd', [cultureinfo]::InvariantCulture) }
            [pscustomobject]@{ HotFixID = $u.HotFixID; InstalledOn = $on; InstalledBy = "EXAMPLECORP\$env:USERNAME PVS-MARKER-7431"; Description = 'Security Update'; CSName = $env:COMPUTERNAME }
        }
    }
    elseif ($ClassName -eq 'Win32_OperatingSystem') { [pscustomobject]@{ LastBootUpTime = [datetime]::Parse((Get-Answer 'boot'), [cultureinfo]::InvariantCulture); CSName = $env:COMPUTERNAME; RegisteredUser = $env:USERNAME } }
    else { throw "the script asks for $ClassName" }
}
function Get-Service {
    [CmdletBinding()] param([string]$Name)
    $v = $Machine.services[$Name]
    if ($null -eq $v) { throw [Microsoft.PowerShell.Commands.ServiceCommandException]::new("Cannot find any service with service name '$Name'.") }
    [pscustomobject]@{ Name = $Name; Status = $v }
}
function Get-NetTCPConnection { [CmdletBinding()] param([string]$State) foreach ($a in (Get-Answer 'tcp')) { [pscustomobject]@{ LocalAddress = $a[0]; LocalPort = [uint16]$a[1]; OwningProcess = 4 } } }
function Get-NetUDPEndpoint { [CmdletBinding()] param() foreach ($a in (Get-Answer 'udp')) { [pscustomobject]@{ LocalAddress = $a[0]; LocalPort = [uint16]$a[1] } } }
function Get-SmbServerConfiguration { [CmdletBinding()] param() [void](Get-Answer 'smb'); [pscustomobject]@{ EnableSMB1Protocol = $false; AuditSmb1Access = $false; ServerName = $env:COMPUTERNAME } }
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
    if ($null -eq $v) { throw [System.InvalidOperationException]::new("No MSFT_ScheduledTask objects found with property 'TaskPath' equal to '$TaskPath' for $env:USERNAME") }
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
