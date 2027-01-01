<#
.SYNOPSIS
Writes down what is on this Windows machine, one fact on a line, and shows what has changed since an earlier time.

.DESCRIPTION
For the first real run of Prepare-ProvasetTarget.ps1. It reads, and it writes text files into the folder in which it
lies and nowhere else. Start it as administrator, in Windows PowerShell:

  powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File 'C:\Program Files\ProvasetSetup\Save-MachineState.ps1' -Name before
  powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File 'C:\Program Files\ProvasetSetup\Save-MachineState.ps1' -Name after -Against before

The first line writes state-before.txt and a copy of sshd_config. The second one writes state-after.txt and shows every
line that came or went, also in difference-before-after.txt.

The files hold the names of the accounts and programs of this machine. They hold no password and no private key.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][ValidatePattern('^[a-z0-9-]{1,30}$')][string]$Name,
    [ValidatePattern('^[a-z0-9-]{0,30}$')][string]$Against = ''
)
$env:PSModulePath = "$PSHOME\Modules"
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$here = $PSScriptRoot
$program = [Environment]::GetFolderPath('ProgramFiles')
$data = [Environment]::GetFolderPath('CommonApplicationData')
$system = [Environment]::SystemDirectory
$ssh = "$data\ssh"
$lines = New-Object System.Collections.Generic.List[string]

function Read-Part {
    # One part of the machine. When Windows does not answer, this stands in the file, and the other parts go on.
    param([string]$What, [scriptblock]$How)
    Write-Host "  reading $What ..."
    try { foreach ($l in @(& $How)) { $lines.Add(([string]$l -replace '[\r\n]+', ' | ')) } }
    catch { $lines.Add("NOT READ: $What ($($_.Exception.GetType().Name))"); Write-Host "    not read: $($_.Exception.Message)" }
}
function Get-Plain { param([string]$Text) return $Text -replace '_[0-9a-f]{4,8}$', '_*' } # services of one sign-in have another number each time

function Get-Sum { param([string]$Path) try { return (Get-FileHash -LiteralPath $Path).Hash } catch { return 'not readable' } }
function Get-Right { param([string]$Path) try { return (Get-Acl -LiteralPath $Path).Sddl } catch { return 'not readable' } }

Write-Host "Writing down the machine as '$Name'. This takes one to three minutes."
Read-Part 'the machine' {
    $os = Get-CimInstance Win32_OperatingSystem
    $v = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    "machine: $($os.Caption), build $($v.CurrentBuild).$($v.UBR), version $($v.DisplayVersion)"
    "machine: started at $($os.LastBootUpTime)"
    "machine: belongs to a domain: $((Get-CimInstance Win32_ComputerSystem).PartOfDomain)"
    "machine: PowerShell $($PSVersionTable.PSVersion), language mode $($ExecutionContext.SessionState.LanguageMode)"
    foreach ($x in Get-ExecutionPolicy -List) { "machine: rule for scripts, $($x.Scope): $($x.ExecutionPolicy)" }
    foreach ($k in 'Component Based Servicing\RebootPending', 'WindowsUpdate\Auto Update\RebootRequired') { "machine: waits for a restart ($k): $(Test-Path -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\$k")" }
}
Read-Part 'the licence' { Get-CimInstance SoftwareLicensingProduct -Filter 'PartialProductKey IS NOT NULL' | Where-Object { $_.Name -like 'Windows*' } | ForEach-Object { "licence: $($_.Name), $($_.Description)" } }
Read-Part 'accounts' { Get-LocalUser | ForEach-Object { "account $($_.Name), number $($_.SID), on: $($_.Enabled), about: $($_.Description)" } }
Read-Part 'groups' {
    foreach ($g in Get-LocalGroup) {
        "group $($g.Name), number $($g.SID)"
        try { Get-LocalGroupMember -SID $g.SID | ForEach-Object { "member of $($g.Name): $($_.Name)" } } catch { "member of $($g.Name): Windows does not list them" }
    }
}
Read-Part 'folders of accounts' { Get-CimInstance Win32_UserProfile | ForEach-Object { "profile $($_.SID) in $($_.LocalPath)" } }
Read-Part 'services' {
    foreach ($s in Get-CimInstance Win32_Service) {
        "service $(Get-Plain $s.Name), start: $($s.StartMode), as: $($s.StartName), program: $(Get-Plain $s.PathName)"
        if ($s.Name -eq 'sshd' -or $s.Name -eq 'ssh-agent') { "service $($s.Name) is now: $($s.State)" }
    }
}
Read-Part 'rules of the firewall' {
    $ports = @{}
    foreach ($f in Get-NetFirewallPortFilter) { $ports[[string]$f.InstanceID] = "$($f.Protocol) $(@($f.LocalPort) -join ',')" }
    $from = @{}
    foreach ($f in Get-NetFirewallAddressFilter) { $from[[string]$f.InstanceID] = @($f.RemoteAddress) -join ',' }
    foreach ($r in Get-NetFirewallRule) { "firewall rule $($r.Name) ($($r.DisplayName)), on: $($r.Enabled), $($r.Direction), $($r.Action), networks: $($r.Profile), port: $($ports[[string]$r.InstanceID]), from: $($from[[string]$r.InstanceID])" }
}
Read-Part 'the firewall itself' { Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object { "firewall for $($_.Name) networks, on: $($_.Enabled), inbound: $($_.DefaultInboundAction)" } }
Read-Part 'tasks' {
    Get-ScheduledTask | ForEach-Object { "task $($_.TaskPath)$(Get-Plain $_.TaskName), on: $($_.State -ne 'Disabled'), as: $($_.Principal.UserId)$($_.Principal.GroupId)" }
    Get-ChildItem -LiteralPath "$system\Tasks" -Directory | ForEach-Object { "folder of tasks $($_.Name)" }
}
Read-Part 'the features OpenSSH' { Get-WindowsCapability -Online -Name 'OpenSSH*' | ForEach-Object { "feature $($_.Name), $($_.State)" } }
Read-Part 'rights of accounts' {
    $file = "$here\rights-$Name.inf"
    & "$system\secedit.exe" /export /areas USER_RIGHTS /cfg $file | Out-Null
    try { Get-Content -LiteralPath $file | Where-Object { $_ -match '^Se' } | ForEach-Object { "right $_" } } finally { Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue }
}
Read-Part 'files' {
    foreach ($p in 'C:\', $data, $program, 'C:\Users') { Get-ChildItem -LiteralPath $p -Force -ErrorAction SilentlyContinue | ForEach-Object { "file $($_.FullName)" } }
    foreach ($p in $ssh, "$data\Provaset", "$program\Provaset", "$system\OpenSSH") {
        if (-not (Test-Path -LiteralPath $p)) { "folder $p is not there"; continue }
        "rights of ${p}: $(Get-Right $p)"
        foreach ($f in Get-ChildItem -LiteralPath $p -Force -Recurse) {
            # A private host key is named with its size and never opened
            $sum = ''
            if (-not $f.PSIsContainer -and $f.Name -notmatch '^ssh_host_.*_key$' -and $f.Extension -ne '.log') { $sum = ", SHA-256 $(Get-Sum $f.FullName)" }
            "file $($f.FullName), $($f.Length) bytes$sum"
            "rights of $($f.FullName): $(Get-Right $f.FullName)"
        }
    }
    foreach ($p in 'C:\', $data, $program) { "rights of ${p}: $(Get-Right $p)" }
}
Read-Part 'the registry' {
    foreach ($k in 'HKLM:\SOFTWARE\OpenSSH', 'HKLM:\SYSTEM\CurrentControlSet\Services\sshd') {
        if (-not (Test-Path -LiteralPath $k)) { "registry $k is not there"; continue }
        "registry $k is there"
        $v = Get-ItemProperty -LiteralPath $k
        foreach ($n in $v.PSObject.Properties) { if ($n.Name -notlike 'PS*') { "registry $k, $($n.Name) = $($n.Value)" } }
    }
}
Read-Part 'open ports' {
    Get-NetTCPConnection -State Listen | Where-Object { $_.LocalPort -lt 49152 } | ForEach-Object {
        $owner = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
        "open port $($_.LocalAddress) $($_.LocalPort), program: $($owner.ProcessName)"
    }
}
Read-Part 'the SSH server' { if (Test-Path -LiteralPath "$ssh\sshd_config") { Copy-Item -LiteralPath "$ssh\sshd_config" -Destination "$here\sshd_config-$Name.txt" -Force } }

$file = "$here\state-$Name.txt"
$lines | Sort-Object -Unique | Set-Content -LiteralPath $file -Encoding UTF8
$missed = @($lines | Where-Object { $_ -like 'NOT READ:*' })
Write-Host ''
Write-Host "Written: $file, $(@(Get-Content -LiteralPath $file).Count) lines"
if ($missed.Count -gt 0) { Write-Host 'These parts are missing in it:'; $missed | ForEach-Object { Write-Host "  $_" } }

if ($Against) {
    $old = "$here\state-$Against.txt"
    if (-not (Test-Path -LiteralPath $old)) { Write-Host "There is no $old to compare with."; exit 2 }
    $changes = @(Compare-Object @(Get-Content -LiteralPath $old -Encoding UTF8) @(Get-Content -LiteralPath $file -Encoding UTF8) | ForEach-Object { $(if ($_.SideIndicator -eq '=>') { 'NEW   ' } else { 'GONE  ' }) + $_.InputObject } | Sort-Object { $_.Substring(6) })
    Write-Host ''
    if ($changes.Count -eq 0) { $changes = @("No difference between '$Against' and '$Name'.") } else { Write-Host "$($changes.Count) lines differ between '$Against' and '$Name':" }
    $changes | Set-Content -LiteralPath "$here\difference-$Against-$Name.txt" -Encoding UTF8
    $changes | ForEach-Object { Write-Host "  $_" }
}
exit $(if ($missed.Count -gt 0) { 3 } else { 0 })
