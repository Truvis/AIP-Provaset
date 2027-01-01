# The window is closed while Windows installs its SSH server: after some seconds the script is killed. Then -Undo, and a
# look some minutes later, because Windows may go on with it by itself.
. "$PSScriptRoot\common.ps1"
$address = Get-OwnAddress
$key = New-Keys
function Use-Script { param([string]$More, [string]$Answer = 'yes') Start-Owner "powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File '$Script' $More" $Answer }
function Show-Now {
    param([string]$When)
    $s = Get-CimInstance Win32_Service -Filter "Name='sshd'"
    Say "LEARNED $When`: feature $((Get-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0).State), service: $($s.StartMode) $($s.State), rules: $(@(Get-NetFirewallRule | Where-Object Name -match 'ssh-' | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) -join ' '), ours: $(Test-Path 'C:\Program Files\Provaset') $(Test-Path C:\ProgramData\Provaset) $(Test-Path C:\ProgramData\ssh), account: $([bool](Get-LocalUser provaset -ErrorAction SilentlyContinue)), installers: $(@(Get-Process dismhost, TiWorker, TrustedInstaller -ErrorAction SilentlyContinue | ForEach-Object Name) -join ',')"
}
[void](New-Item -ItemType Directory -Force $S); Copy-Item "$Given\windows\Prepare-ProvasetTarget.ps1", "$Lab\Save-MachineState.ps1" $S
Save-State 'before'
foreach ($after in $(if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 20, 100 } else { 4, 12, 20 })) {
    Part "Killed $after seconds after the installation began" {
        $p = Start-Process powershell.exe "-NoProfile -ExecutionPolicy RemoteSigned -File `"$Script`" -Key `"$key`" -From $address -Yes" -PassThru -WindowStyle Hidden -RedirectStandardOutput "$Work\o.txt" -RedirectStandardError "$Work\e.txt"
        for ($i = 0; $i -lt 600 -and -not ((Get-Content "$Work\o.txt" -Raw) -match 'Installing the SSH server of Windows'); $i++) { Start-Sleep -Milliseconds 100 }
        Start-Sleep $after
        $ran = -not $p.HasExited; $at = @(Get-Content "$Work\o.txt" | Where-Object { $_ -match '^- ' })[-1]
        if ($ran) { Native 'taskkill.exe' @('/F', '/PID', $p.Id) | Out-Null }
        Say "it was at: $at (still running: $ran)"
        Show-Now 'right after the kill'
        Use-Script '-Undo'; Check ($Code -eq 0) "-Undo ($Code)"
        Show-Now 'after -Undo'
        if ("$Said" -match 'start this script with -Undo once more') {
            Say 'LEARNED the server had not come after three minutes'
            for ($i = 0; $i -lt 40 -and -not (Get-Service sshd -ErrorAction SilentlyContinue); $i++) { Start-Sleep 15 }
            Show-Now 'after a longer time'; Use-Script '-Undo'; Check ($Code -eq 0) "a second -Undo ($Code)"; Show-Now 'after the second -Undo'
        }
        Start-Sleep 90; Show-Now '90 seconds later'
        $s = Get-Service sshd -ErrorAction SilentlyContinue
        Check (-not $s -or ($s.Status -ne 'Running' -and $s.StartType -ne 'Automatic')) 'no SSH server runs or starts with Windows'
        if ($s) {
            Say 'LEARNED Windows went on with it: the feature is there. What does -Undo say, and what a new set-up?'
            Use-Script '-Undo'; Use-Script "-Key '$key' -From $address"; Check ($Code -eq 0) "a new set-up ($Code)"; Use-Script '-Undo'
            Show-Now 'after both'
            if (Get-Service sshd -ErrorAction SilentlyContinue) { Remove-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0 | Out-Null; Get-NetFirewallRule -Name OpenSSH-Server-In-TCP -ErrorAction SilentlyContinue | Remove-NetFirewallRule }
        }
    }
}
Save-State 'after' 'before'
Say "$Bad wrong"
exit $(if ($Bad) { 1 } else { 0 })
