# Stands in for the Windows machine that Prepare-ProvasetTarget.ps1 changes. target.ps1 puts it behind the functions of
# the script that touch the machine, so that these here count. The whole machine is one table, $global:M. So a test can
# say: after -Undo it is the machine from before, in every part. Each change is counted, and one of them can fail.
#
# The commands take the parameters that Microsoft documents and no others, so a wrong name is found here. The settings of
# the SSH server are read by a real sshd of OpenSSH. What none of this shows: that Windows does what is played here.

function Use-Change {
    param([string]$What)
    $global:M.changes++
    [void]$global:Log.Add($What)
    if ($global:M.changes -eq $global:FailAt) { throw [System.InvalidOperationException]::new("planned failure of: $What") }
}
function Stop-NotFound { param($Cmdlet, [string]$Text) $Cmdlet.WriteError([System.Management.Automation.ErrorRecord]::new([System.InvalidOperationException]::new($Text), 'NotFound', 'ObjectNotFound', $null)) }

function Get-PvtPlace {
    param([string]$Name)
    return @{ system = 'C:\Windows\system32'; programs = 'C:\Program Files\Provaset'; notes = 'C:\Program Files\Provaset\before.json'; copy = 'C:\Program Files\Provaset\sshd_config.before'
        data = 'C:\ProgramData\Provaset'; ssh = 'C:\ProgramData\ssh'; config = 'C:\ProgramData\ssh\sshd_config'; keys = 'C:\ProgramData\ssh\provaset_authorized_keys' }[$Name]
}
function Test-PvtAdministrator { return $global:M.admin }
function Get-PvtShell { return @($global:M.shell) }
function Get-PvtMe { return $global:M.me }
function Start-PvtPause { param([int]$Seconds) $global:Waited += $Seconds }
function Read-Host { param([string]$Prompt) if ($null -eq $global:Answer) { throw 'nobody is here' } return $global:Answer }

# --- files -------------------------------------------------------------------------------
$AdminsOnly = @{ owner = 'S-1-5-32-544'; rules = @(@('Allow', 'S-1-5-18', 2032127), @('Allow', 'S-1-5-32-544', 2032127)) }
function Copy-Acl { param($From) return @{ owner = $From.owner; rules = @($From.rules | ForEach-Object { , @($_[0], $_[1], $_[2]) }) } }
function Get-Above { param([string]$Path) return $Path.Substring(0, $Path.LastIndexOf('\')) }
function Get-PvtBytes { param([string]$Path) if (-not $global:M.files.ContainsKey($Path)) { return $null } return , [Convert]::FromBase64String($global:M.files[$Path]) }
function Set-PvtBytes {
    param([string]$Path, [byte[]]$Bytes)
    Use-Change "write $Path"
    $above = Get-Above $Path
    if (-not $global:M.folders.ContainsKey($above)) { throw [System.IO.DirectoryNotFoundException]::new($Path) }
    if (-not $global:M.files.ContainsKey($Path)) { $global:M.acl[$Path] = Copy-Acl $global:M.acl[$above] }
    $global:M.files[$Path] = [Convert]::ToBase64String($Bytes)
}
function Test-PvtFolder { param([string]$Path) return $global:M.folders.ContainsKey($Path) }
function Get-PvtNames {
    param([string]$Path)
    return @(@($global:M.files.Keys) + @($global:M.folders.Keys) | Where-Object { $_.StartsWith("$Path\") -and -not $_.Substring($Path.Length + 1).Contains('\') } | ForEach-Object { $_.Substring($Path.Length + 1) } | Sort-Object)
}
function New-PvtFolder { param([string]$Path) Use-Change "make the folder $Path"; $global:M.folders[$Path] = $true; $global:M.acl[$Path] = Copy-Acl $AdminsOnly }
function Remove-PvtFile { param([string]$Path) if ($global:M.files.ContainsKey($Path)) { Use-Change "delete $Path"; $global:M.files.Remove($Path); $global:M.acl.Remove($Path) } }
function Remove-PvtFolder {
    param([string]$Path)
    if (-not (Test-PvtFolder $Path)) { return $true }
    if (@(Get-PvtNames $Path).Count -gt 0) { return $false }
    Use-Change "delete the folder $Path"; $global:M.folders.Remove($Path); $global:M.acl.Remove($Path); return $true
}
function Get-Acl {
    [CmdletBinding()] param([string]$LiteralPath)
    if (-not $global:M.acl.ContainsKey($LiteralPath)) { throw [System.Management.Automation.ItemNotFoundException]::new($LiteralPath) }
    $acl = [pscustomobject]@{ Data = $global:M.acl[$LiteralPath] }
    $acl | Add-Member ScriptMethod GetOwner { param($Kind) [pscustomobject]@{ Value = $this.Data.owner } }
    $acl | Add-Member ScriptMethod GetAccessRules { param($Explicit, $Inherited, $Kind) foreach ($r in $this.Data.rules) { [pscustomobject]@{ AccessControlType = $r[0]; IdentityReference = [pscustomobject]@{ Value = $r[1] }; FileSystemRights = [int]$r[2] } } }
    return $acl
}

# --- programs of Windows -------------------------------------------------------------------
function Invoke-Real {
    # The real sshd. Its file is the one of the played machine.
    param([string[]]$Words, [string]$Path)
    $file = "/tmp/pvt-$PID.conf"
    [System.IO.File]::WriteAllBytes($file, (Get-PvtBytes $Path))
    $lines = @(& /usr/sbin/sshd @($Words | ForEach-Object { if ($_ -eq $Path) { $file } else { $_ } }) 2>&1 | ForEach-Object { [string]$_ })
    return @{ Code = $LASTEXITCODE; Lines = $lines }
}
function Invoke-PvtProgram {
    param([string]$Program, [string[]]$Arguments)
    foreach ($a in $Arguments) { if ($a.Contains('"') -or $a.EndsWith('\')) { throw "this word would not reach the program whole: $a" } }
    switch -Regex ($Program) {
        '^C:\\Windows\\System32\\OpenSSH\\sshd\.exe$' { return Invoke-Real -Words $Arguments -Path $Arguments[[Array]::IndexOf($Arguments, '-f') + 1] }
        '^C:\\Windows\\System32\\OpenSSH\\ssh-keygen\.exe$' {
            if ("$($Arguments[0..1])" -ne '-l -f' -or -not $global:M.files.ContainsKey($Arguments[2])) { return @{ Code = 255; Lines = @('no') } }
            return @{ Code = 0; Lines = @('256 SHA256:0123456789abcdefghijABCDEFGHIJ0123456789+/a SYSTEM@PVS-HOST-77 (ED25519)') }
        }
        '^C:\\Windows\\system32\\icacls\.exe$' {
            $path = $Arguments[0]
            if (-not $global:M.acl.ContainsKey($path)) { return @{ Code = 2; Lines = @('The system cannot find the file specified.') } }
            Use-Change "rights of $path"
            $acl = $global:M.acl[$path]
            if ($Arguments[1] -eq '/setowner') { $acl.owner = $Arguments[2].TrimStart('*'); return @{ Code = 0; Lines = @() } }
            if ("$($Arguments[1..2])" -ne '/inheritance:r /grant:r') { throw "icacls: $Arguments" }
            $rules = @()
            foreach ($a in $Arguments[3..($Arguments.Count - 1)]) {
                if ($a -cnotmatch '^\*(S-1-[0-9-]+):(\(OI\)\(CI\))?(F|RX)$') { throw "icacls does not know this: $a" }
                if ([bool]$Matches[2] -ne $global:M.folders.ContainsKey($path)) { throw "icacls: inheritance is for folders: $a" }
                $rules += , @('Allow', $Matches[1], @{ F = 2032127; RX = 1179817 }[$Matches[3]])
            }
            $acl.rules = $rules
            if ($global:M.folders.ContainsKey($path)) { foreach ($n in @($global:M.files.Keys | Where-Object { $_.StartsWith("$path\") })) { $global:M.acl[$n].rules = $rules } }
            return @{ Code = 0; Lines = @() }
        }
        '^C:\\Windows\\system32\\secedit\.exe$' {
            if ($global:M.secedit -eq 'missing') { return @{ Code = 1; Lines = @() } }
            $cfg = $Arguments[[Array]::IndexOf($Arguments, '/cfg') + 1]
            if ("$($Arguments[[Array]::IndexOf($Arguments, '/areas') + 1])" -ne 'USER_RIGHTS') { throw 'secedit would change more than the user rights' }
            if ($Arguments[0] -eq '/export') {
                $text = "[Unicode]`r`nUnicode=yes`r`n[Privilege Rights]`r`n"
                foreach ($r in ($global:M.rights.Keys | Sort-Object)) { if (@($global:M.rights[$r]).Count) { $text += "$r = $([string]::Join(',', @($global:M.rights[$r])))`r`n" } }
                $global:M.files[$cfg] = [Convert]::ToBase64String([byte[]]([Text.Encoding]::Unicode.GetPreamble() + [Text.Encoding]::Unicode.GetBytes("$text[Version]`r`nsignature=`"`$CHICAGO`$`"`r`nRevision=1`r`n")))
                $global:M.acl[$cfg] = Copy-Acl $AdminsOnly
                return @{ Code = 0; Lines = @() }
            }
            if ($Arguments[0] -ne '/configure' -or $Arguments -notcontains '/db') { throw "secedit: $Arguments" }
            Use-Change 'user rights'
            $text = [Text.Encoding]::Unicode.GetString((Get-PvtBytes $cfg)).TrimStart([char]0xFEFF)
            if (-not $text.StartsWith("[Unicode]`r`nUnicode=yes") -or $text -notmatch '(?m)^signature="\$CHICAGO\$"\r$') { throw 'secedit: this is no template' }
            foreach ($n in 'rights.sdb', 'rights.jfm', 'rights.log') { $global:M.files["C:\Program Files\Provaset\$n"] = ''; $global:M.acl["C:\Program Files\Provaset\$n"] = Copy-Acl $AdminsOnly }
            if ($global:M.secedit -eq 'deaf') { return @{ Code = 0; Lines = @() } }
            foreach ($line in ($text.Substring($text.IndexOf('[Privilege Rights]')) -split "`r`n" | Select-Object -Skip 1 | Where-Object { $_ })) {
                $w = $line -split ' = ', 2
                $global:M.rights[$w[0]] = @($w[1].Split(',') | Where-Object { $_ })
            }
            return @{ Code = 3; Lines = @() } # done with warnings
        }
    }
    throw "the script starts $Program"
}

# --- services and the SSH server -------------------------------------------------------------
$DefaultConfig = "# settings of the server`r`nAuthorizedKeysFile`t.ssh/authorized_keys`r`nSubsystem`tsftp`tsftp-server.exe`r`n`r`nMatch Group administrators`r`n       AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys`r`n"
function Set-Played { param([string]$Path, [byte[]]$Bytes) $global:M.files[$Path] = [Convert]::ToBase64String($Bytes); if (-not $global:M.acl.ContainsKey($Path)) { $global:M.acl[$Path] = Copy-Acl $AdminsOnly } }
function Get-CimInstance {
    [CmdletBinding()] param([string]$ClassName, [string]$Filter, [string[]]$Property)
    if ($ClassName -eq 'Win32_Service' -and $Filter -eq "Name='sshd'") {
        $s = $global:M.service
        if ($s) { [pscustomobject]@{ Name = 'sshd'; PathName = $s.path; StartMode = $s.start; State = $s.state } }
    }
    elseif ($ClassName -eq 'Win32_OperatingSystem') { [pscustomobject]@{ BuildNumber = $global:M.build; ProductType = $global:M.product } }
    elseif ($ClassName -eq 'Win32_UserProfile' -and $Filter -match "^SID='(S-1-5-21-[0-9-]+)'$") { if ($global:M.profiles -contains $Matches[1]) { [pscustomobject]@{ Sid = $Matches[1] } } }
    else { throw "the script asks for $ClassName, $Filter" }
}
function Remove-CimInstance { [CmdletBinding()] param([Parameter(ValueFromPipeline)]$InputObject) process { if ($InputObject) { Use-Change 'delete the profile'; if ($global:M.profile_in_use) { throw 'in use' }; $global:M.profiles = @($global:M.profiles | Where-Object { $_ -ne $InputObject.Sid }) } } }
function Start-Played {
    # What the server does when Windows starts it: wmain_sshd.c of github.com/PowerShell/openssh-portable
    $ssh = 'C:\ProgramData\ssh'
    foreach ($f in $ssh, "$ssh\logs") { if (-not $global:M.folders.ContainsKey($f)) { $global:M.folders[$f] = $true; $global:M.acl[$f] = Copy-Acl $AdminsOnly } }
    if (-not $global:M.files.ContainsKey("$ssh\sshd_config")) { Set-Played "$ssh\sshd_config" ([Text.Encoding]::ASCII.GetBytes($DefaultConfig)) }
    if (-not $global:M.files.ContainsKey("$ssh\ssh_host_ed25519_key")) {
        Set-Played "$ssh\ssh_host_ed25519_key" ([byte[]]@(1))
        Set-Played "$ssh\ssh_host_ed25519_key.pub" ([Text.Encoding]::ASCII.GetBytes("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPlayedPlayedPlayedPlayedPlayedPlayedPlay SYSTEM@PVS-HOST-77`n"))
    }
    $r = Invoke-Real -Words '-t', '-f', "$ssh\sshd_config" -Path "$ssh\sshd_config"
    $block = [Text.Encoding]::ASCII.GetString((Get-PvtBytes "$ssh\sshd_config")).Contains('BEGIN PROVASET')
    if ($r.Code -ne 0 -or ($global:M.hates_block -and $block)) { $global:M.service.state = 'Stopped' } else { $global:M.service.state = 'Running'; $global:M.active = $global:M.files["$ssh\sshd_config"] }
}
function Start-Service { [CmdletBinding()] param([string]$Name) if ($Name -ne 'sshd') { throw $Name }; Use-Change 'start sshd'; if ($global:M.service.start -eq 'Disabled') { throw 'it is disabled' }; Start-Played }
function Restart-Service { [CmdletBinding()] param([string]$Name, [switch]$Force) if ($Name -ne 'sshd') { throw $Name }; Use-Change 'restart sshd'; if ($global:M.service.start -eq 'Disabled') { throw 'it is disabled' }; Start-Played }
function Stop-Service { [CmdletBinding()] param([string]$Name, [switch]$Force) if ($Name -ne 'sshd') { throw $Name }; Use-Change 'stop sshd'; $global:M.service.state = 'Stopped'; $global:M.active = '' }
function Set-Service { [CmdletBinding()] param([string]$Name, [ValidateSet('Automatic', 'Manual', 'Disabled')][string]$StartupType) if ($Name -ne 'sshd') { throw $Name }; Use-Change "sshd starts $StartupType"; $global:M.service.start = @{ Automatic = 'Auto'; Manual = 'Manual'; Disabled = 'Disabled' }[$StartupType] }
function Get-WindowsCapability { [CmdletBinding()] param([switch]$Online, [string]$Name) if (-not $Online -or $Name -ne 'OpenSSH.Server~~~~0.0.1.0') { throw $Name }; if ($global:M.capability -ne 'none') { [pscustomobject]@{ Name = $Name; State = $global:M.capability } } }
function Add-WindowsCapability {
    [CmdletBinding()] param([switch]$Online, [string]$Name)
    if (-not $Online -or $Name -ne 'OpenSSH.Server~~~~0.0.1.0') { throw $Name }
    Use-Change 'install the server'
    if ($global:M.source -eq 'silent') { return [pscustomobject]@{ Online = $true; RestartNeeded = $false } }
    if ($global:M.source -eq 'refused') { throw 'Add-WindowsCapability failed. Error code = 0x800f0954' }
    if ($global:M.source -eq 'restart') { return [pscustomobject]@{ Online = $true; RestartNeeded = $true } }
    $global:M.capability = 'Installed'
    $global:M.service = @{ path = 'C:\Windows\System32\OpenSSH\sshd.exe'; start = 'Manual'; state = 'Stopped' }
    $global:M.rules['OpenSSH-Server-In-TCP'] = @{ enabled = 'True'; port = 22; from = @('Any') }
    return [pscustomobject]@{ Online = $true; RestartNeeded = $false }
}
function Remove-WindowsCapability { [CmdletBinding()] param([switch]$Online, [string]$Name) if (-not $Online -or $Name -ne 'OpenSSH.Server~~~~0.0.1.0') { throw $Name }; Use-Change 'remove the server'; $global:M.capability = 'NotPresent'; $global:M.service = $null; [pscustomobject]@{ RestartNeeded = $false } }
function Get-NetTCPConnection { [CmdletBinding()] param([int]$LocalPort, [string]$State) if ($global:M.other_server) { [pscustomobject]@{ LocalPort = $LocalPort } } }
function Get-ExecutionPolicy { [CmdletBinding()] param([string]$Scope) if ($Scope -ne 'MachinePolicy') { throw $Scope }; return $global:M.policy }
function Get-PvtSetting { param([string]$Path, [string]$Name) return [string]$global:M.registry["$Path\$Name"] }

# --- the firewall ------------------------------------------------------------------------------
function Get-NetFirewallRule { [CmdletBinding()] param([string]$Name) $r = $global:M.rules[$Name]; if ($r) { [pscustomobject]@{ Name = $Name; Enabled = $r.enabled } } else { Stop-NotFound $PSCmdlet $Name } }
function New-NetFirewallRule {
    [CmdletBinding()] param([string]$Name, [string]$DisplayName, [string]$Description, [ValidateSet('True', 'False')][string]$Enabled, [ValidateSet('Inbound', 'Outbound')][string]$Direction, [ValidateSet('Allow', 'Block')][string]$Action, [string]$Protocol, [string[]]$LocalPort, [string[]]$RemoteAddress, [string]$Profile)
    if ($Direction -ne 'Inbound' -or $Action -ne 'Allow' -or $Protocol -ne 'TCP') { throw 'another rule' }
    Use-Change "make the rule $Name"; $global:M.rules[$Name] = @{ enabled = $Enabled; port = [int]$LocalPort[0]; from = @($RemoteAddress) }; [pscustomobject]@{ Name = $Name }
}
function Remove-NetFirewallRule { [CmdletBinding()] param([string]$Name) if (-not $global:M.rules.ContainsKey($Name)) { throw $Name }; Use-Change "remove the rule $Name"; $global:M.rules.Remove($Name) }
function Disable-NetFirewallRule { [CmdletBinding()] param([string]$Name) Use-Change "switch the rule $Name off"; $global:M.rules[$Name].enabled = 'False' }
function Enable-NetFirewallRule { [CmdletBinding()] param([string]$Name) Use-Change "switch the rule $Name on"; $global:M.rules[$Name].enabled = 'True' }

# --- accounts ------------------------------------------------------------------------------------
function Get-LocalUser { [CmdletBinding()] param() foreach ($n in $global:M.users.Keys) { $u = $global:M.users[$n]; [pscustomobject]@{ Name = $n; SID = $u.sid; Description = $u.about; Enabled = $u.enabled } } }
function New-LocalUser {
    [CmdletBinding()] param([string]$Name, [securestring]$Password, [ValidateLength(0, 48)][string]$Description, [string]$FullName, [switch]$PasswordNeverExpires, [switch]$UserMayNotChangePassword, [switch]$AccountNeverExpires)
    Use-Change "make the account $Name"
    if ($global:M.users.ContainsKey($Name)) { throw 'it exists' }
    $global:Password = [System.Net.NetworkCredential]::new('', $Password).Password
    $global:M.users[$Name] = @{ sid = 'S-1-5-21-1111111111-2222222222-3333333333-1005'; about = $Description; enabled = $true }
}
function Remove-LocalUser { [CmdletBinding()] param([string]$SID) Use-Change 'remove the account'; $n = @($global:M.users.Keys | Where-Object { $global:M.users[$_].sid -eq $SID }); if ($n.Count -ne 1) { throw $SID }; $global:M.users.Remove($n[0]); foreach ($g in $global:M.groups.Values) { $g.members = @($g.members | Where-Object { $_ -ne $SID }) } }
function Get-LocalGroup { [CmdletBinding()] param() foreach ($n in $global:M.groups.Keys) { [pscustomobject]@{ Name = $n; SID = $global:M.groups[$n].sid } } }
function Get-LocalGroupMember { [CmdletBinding()] param([string]$SID) foreach ($g in $global:M.groups.Values) { if ($g.sid -eq $SID) { if ($g['broken']) { throw 'Failed to compare two elements in the array.' }; foreach ($m in $g.members) { [pscustomobject]@{ SID = $m } } } } }
function Add-LocalGroupMember { [CmdletBinding()] param([string]$SID, [string[]]$Member) Use-Change 'add to the group'; foreach ($g in $global:M.groups.Values) { if ($g.sid -eq $SID) { $g.members += $global:M.users[$Member[0]].sid } } }

# --- the task -------------------------------------------------------------------------------------
function Get-ScheduledTask { [CmdletBinding()] param([string]$TaskPath, [string]$TaskName) $t = $global:M.tasks["$TaskPath$TaskName"]; if ($t) { [pscustomobject]@{ State = 'Ready'; Principal = [pscustomobject]@{ UserId = ([xml]$t.xml).Task.Principals.Principal.UserId } } } else { Stop-NotFound $PSCmdlet $TaskName } }
function Get-ScheduledTaskInfo { [CmdletBinding()] param([string]$TaskPath, [string]$TaskName) [pscustomobject]@{ LastTaskResult = [uint32]$global:M.tasks["$TaskPath$TaskName"].last } }
function Register-ScheduledTask { [CmdletBinding()] param([string]$TaskPath, [string]$TaskName, [string]$Xml, [switch]$Force) Use-Change 'register the task'; [void]([xml]$Xml); $global:M.tasks["$TaskPath$TaskName"] = @{ xml = $Xml; last = 267011 }; $global:M.taskfolder = $true; [pscustomobject]@{ TaskName = $TaskName } }
function Unregister-ScheduledTask { [CmdletBinding(SupportsShouldProcess)] param([string]$TaskPath, [string]$TaskName) if (-not $PSBoundParameters.ContainsKey('Confirm')) { throw 'it would ask' }; Use-Change 'remove the task'; $global:M.tasks.Remove("$TaskPath$TaskName") }
function Stop-ScheduledTask { [CmdletBinding()] param([string]$TaskPath, [string]$TaskName) }
function Remove-PvtTaskFolder { Use-Change 'remove the folder of the task'; $global:M.taskfolder = $false }
function Start-ScheduledTask {
    [CmdletBinding()] param([string]$TaskPath, [string]$TaskName)
    Use-Change 'start the task'
    $data = 'C:\ProgramData\Provaset'
    if ($global:M.reading -eq 'fails') { Set-Played "$data\facts.error" ([Text.Encoding]::ASCII.GetBytes('ManagementException')); $global:M.tasks["$TaskPath$TaskName"].last = 2; return }
    if ($global:M.reading -eq 'hangs') { $global:M.tasks["$TaskPath$TaskName"].last = 267009; return }
    Set-Played "$data\facts.json" ([Text.Encoding]::ASCII.GetBytes("{`n `"collected_at`": `"$([datetime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"))`"`n}"))
    $global:M.acl["$data\facts.json"] = Copy-Acl $global:M.acl[$data]
    $global:M.tasks["$TaskPath$TaskName"].last = 0
}
