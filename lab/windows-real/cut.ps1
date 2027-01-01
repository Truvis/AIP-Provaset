# The set-up, a second set-up, or -Undo is killed right before each of its changes on a real Windows, and the real
# -Undo has to bring back the machine from before. KIND is setup, second or undo. SLICE is such as 2/4: every fourth change.
. "$PSScriptRoot\common.ps1"
$address = Get-OwnAddress
$key = New-Keys
$second = ((Get-Content "$Work\other.pub") -split ' ')[0..1] -join ' '
$kind = [string]$env:KIND; $slice, $slices = @([string]$env:SLICE -split '/' | ForEach-Object { [int]$_ })
$cutFile = "$Work\cut.txt"

$inject = @'
$script:CutAt = [int]$env:LAB_CUT; $script:CutN = 0
function Use-Cut {
    param([string]$What)
    $script:CutN++
    [IO.File]::AppendAllText('C:\labwork\cut.txt', "$($script:CutN) $What`r`n")
    if ($script:CutN -eq $script:CutAt) { [Diagnostics.Process]::GetCurrentProcess().Kill(); Start-Sleep 60 }
}
Import-Module NetSecurity, ScheduledTasks, Dism, CimCmdlets, NetTCPIP, Microsoft.PowerShell.LocalAccounts # first, or their commands would take the place of these here
foreach ($n in 'Write-PvtFile', 'Move-PvtFile', 'New-PvtFolder', 'Set-PvtRights', 'Remove-PvtFile', 'Remove-PvtFolder', 'Remove-PvtTaskFolder', 'Invoke-PvtProgram') { Set-Item "function:script:Org-$n" (Get-Item "function:$n").ScriptBlock }
function Write-PvtFile { Use-Cut "write $($args[1])"; Org-Write-PvtFile @args }
function Move-PvtFile { Use-Cut "swap $($args[3])"; Org-Move-PvtFile @args }
function New-PvtFolder { Use-Cut "make the folder $($args[1])"; Org-New-PvtFolder @args }
function Set-PvtRights { Use-Cut "rights of $($args[1])"; Org-Set-PvtRights @args }
function Remove-PvtFile { if ([IO.File]::Exists([string]$args[-1])) { Use-Cut "delete $($args[-1])" }; Org-Remove-PvtFile @args }
function Remove-PvtFolder { if ([IO.Directory]::Exists([string]$args[-1])) { Use-Cut "delete the folder $($args[-1])" }; Org-Remove-PvtFolder @args }
function Remove-PvtTaskFolder { Use-Cut 'remove the folder of the task'; Org-Remove-PvtTaskFolder }
function Invoke-PvtProgram { if ("$args" -match 'icacls|/configure') { Use-Cut ("$args" -replace '^.*System32.', '') }; Org-Invoke-PvtProgram @args }
foreach ($n in 'NetSecurity\Disable-NetFirewallRule', 'NetSecurity\Enable-NetFirewallRule', 'NetSecurity\New-NetFirewallRule', 'NetSecurity\Remove-NetFirewallRule',
    'Microsoft.PowerShell.LocalAccounts\New-LocalUser', 'Microsoft.PowerShell.LocalAccounts\Remove-LocalUser', 'Microsoft.PowerShell.LocalAccounts\Add-LocalGroupMember',
    'Microsoft.PowerShell.Management\Set-Service', 'Microsoft.PowerShell.Management\Start-Service', 'Microsoft.PowerShell.Management\Restart-Service', 'Microsoft.PowerShell.Management\Stop-Service',
    'Dism\Add-WindowsCapability', 'Dism\Remove-WindowsCapability', 'ScheduledTasks\Register-ScheduledTask', 'ScheduledTasks\Start-ScheduledTask', 'ScheduledTasks\Stop-ScheduledTask') {
    $short = $n.Split('\')[1]
    Set-Item "function:script:$short" ([scriptblock]::Create("Use-Cut ""$short `$((`$args -join ' ' -replace '\s+', ' ').PadRight(70).Substring(0, 70))""; $n @args"))
}
function Unregister-ScheduledTask { param($TaskPath, $TaskName, [switch]$Confirm, $ErrorAction) Use-Cut "Unregister-ScheduledTask $TaskName"; ScheduledTasks\Unregister-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Confirm:$false -ErrorAction Stop }
function Remove-CimInstance { $all = @($input); if ($all.Count) { Use-Cut 'delete the profile'; $all | CimCmdlets\Remove-CimInstance @args } }

'@
function Get-Plain { param([string]$Path) return (Get-Acl $Path).Sddl -replace 'G:.*?D:', 'D:' } # without the second owner, which Windows does not use
function Get-Quick {
    # The parts of the machine that the script can touch, as one text
    $l = New-Object System.Collections.Generic.List[string]
    Get-LocalUser | ForEach-Object { $l.Add("account $($_.Name) $($_.Enabled)") }
    Get-LocalGroup | Where-Object Name -like 'OpenSSH*' | ForEach-Object { $g = $_; $l.Add("group $($g.Name)"); Get-LocalGroupMember -SID $g.SID -ErrorAction SilentlyContinue | ForEach-Object { $l.Add("member $($_.Name)") } }
    $s = Get-CimInstance Win32_Service -Filter "Name='sshd'"; $l.Add("sshd $($s.StartMode) $($s.State)")
    Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'ssh|provaset' } | ForEach-Object { $l.Add("rule $($_.Name) $($_.Enabled)") }
    Get-ScheduledTask -TaskPath '\Provaset\' -ErrorAction SilentlyContinue | ForEach-Object { $l.Add("task $($_.TaskName)") }
    $l.Add("folder of tasks $(Test-Path "$env:SystemRoot\System32\Tasks\Provaset")")
    $f = "$Work\r.inf"; Native 'secedit.exe' @('/export', '/areas', 'USER_RIGHTS', '/cfg', $f) | Out-Null; Get-Content $f | Where-Object { $_ -match '^SeDeny' } | ForEach-Object { $l.Add($_) }; Remove-Item $f
    Get-CimInstance Win32_UserProfile | ForEach-Object { $l.Add("profile $($_.LocalPath)") }
    Get-ChildItem C:\Users -Force | ForEach-Object { $l.Add("home $($_.Name)") }
    foreach ($p in 'C:\ProgramData\ssh', 'C:\ProgramData\Provaset', 'C:\Program Files\Provaset') {
        if (-not (Test-Path $p)) { $l.Add("no $p"); continue }
        $l.Add("$p $(Get-Plain $p)")
        Get-ChildItem $p -Recurse -Force | Where-Object { $_.Name -notin 'sshd.pid' -and $_.Extension -ne '.log' } | ForEach-Object { $h = ''; if (-not $_.PSIsContainer) { $h = (Get-FileHash $_.FullName).Hash }; $l.Add("$($_.FullName) $h $(Get-Plain $_.FullName)") }
    }
    return [string]::Join("`n", @($l | Sort-Object))
}
function Start-It {
    # The script or the one that is cut, without a question. Its words go into a file.
    param([string]$File, [string[]]$Words, [int]$Cut = 0)
    Remove-Item $cutFile -ErrorAction SilentlyContinue
    $env:LAB_CUT = $Cut
    $ErrorActionPreference = 'Continue'
    $t = [Diagnostics.Stopwatch]::StartNew()
    $script:Text = @(& powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File $File @Words -Yes 2>&1 | ForEach-Object { [string]$_ })
    $script:Code = $LASTEXITCODE; $script:Took = $t.Elapsed.TotalSeconds
    $script:Log = @(Get-Content $cutFile -ErrorAction SilentlyContinue)
}
Part 'Get ready' {
    [void](New-Item -ItemType Directory -Force $S); Copy-Item "$Given\windows\Prepare-ProvasetTarget.ps1" $S
    $text = [IO.File]::ReadAllText($Script); $mark = '# --- words ---'
    if (@([regex]::Matches($text, "(?m)^$mark")).Count -ne 1) { throw 'the mark is not there' }
    [IO.File]::WriteAllText("$S\Cut.ps1", $text.Replace($mark, "$inject$mark"))
    $script:Before = Get-Quick; $Before
}
$set = @('-Key', $key, '-From', $address); $again = @('-Key', $second, '-From', "$address,192.0.2.7")
$all = 0
Part "Count the changes of: $kind" {
    if ($kind -eq 'setup') { Start-It "$S\Cut.ps1" $set }
    else { Start-It $Script $set; Check ($Code -eq 0) "set up ($Code)"; if ($kind -eq 'second') { Start-It "$S\Cut.ps1" $again } else { Start-It "$S\Cut.ps1" @('-Undo') } }
    $Log; $script:all = $Log.Count
    Check ($Code -eq 0 -and $all -gt 10) "$kind without a cut: $all changes, exit $Code, $('{0:N0}' -f $Took) s"
    if ($Code) { $Text }
    if ($kind -ne 'undo') { Start-It $Script @('-Undo'); Check ($Code -eq 0) "-Undo ($Code), $('{0:N0}' -f $Took) s" }
    $now = Get-Quick; Check ($now -ceq $Before) 'the machine from before'
    if ($now -cne $Before) { Compare-Object ($Before -split "`n") ($now -split "`n") | Format-Table -AutoSize -Wrap }
}
$end = (Get-Date).AddMinutes(32); $done = 0
for ($n = $slice; $n -le $all; $n += $slices) {
    if ((Get-Date) -gt $end) { Say "the time is over at change $n of $all"; break }
    if ($kind -ne 'setup') { Start-It $Script $set; if ($Code) { Check $false "set up before the cut $n ($Code)"; $Text; break } }
    Start-It "$S\Cut.ps1" $(if ($kind -eq 'setup') { $set } elseif ($kind -eq 'second') { $again } else { @('-Undo') }) $n
    $where = @($Log)[-1]; $cutCode = $Code
    Start-It $Script @('-Undo'); $first = $Code; $words = $Text
    if ($first) { Start-It $Script @('-Undo') }
    if ("$words" -match 'In 20 minutes start this script with -Undo once more') {
        # It cannot know whether Windows goes on with an installation. The lab does not wait for an hour: it makes the notes older.
        $notes = 'C:\Program Files\Provaset\before.json'; $waited = $true
        [IO.File]::WriteAllText($notes, ([IO.File]::ReadAllText($notes) -replace '("installing": *")[0-9]{12}"', '${1}202601010000"'))
        Say "LEARNED -Undo keeps its notes and asks to be started once more, after $('{0:N0}' -f $Took) s"; Start-It $Script @('-Undo')
    }
    $now = Get-Quick; $good = $now -ceq $Before
    Check ($good -and $first -eq 0) "killed before: $where (exit $cutCode). -Undo ends with $first, and it is the machine from before: $good"
    if (-not $good -or $first) {
        Say '::group::more'; $words; Compare-Object ($Before -split "`n") ($now -split "`n") | Format-Table -AutoSize -Wrap | Out-Host; Say '::endgroup::'
        if (-not $good) { $Before = $now }
    }
    $done++
}
Say "$done changes were cut in this slice ($kind, $slice/$slices of $all). $Bad wrong"
exit $(if ($Bad) { 1 } else { 0 })
