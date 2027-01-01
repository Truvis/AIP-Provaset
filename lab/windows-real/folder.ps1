# The folder C:\Users\provaset stayed after -Undo. Why, and what takes it away?
. "$PSScriptRoot\common.ps1"
$address = Get-OwnAddress
$key = New-Keys
function Use-Script { param([string]$More, [string]$Answer = 'yes') Start-Owner "powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File '$Script' $More" $Answer }
function Show-Profile {
    param([string]$When)
    $p = Get-CimInstance Win32_UserProfile -Filter "SID='$sid'"
    Say "$When`: there: $([bool]$p), loaded: $($p.Loaded), last use: $($p.LastUseTime), hive: $(Test-Path "Registry::HKEY_USERS\$sid"), classes: $(Test-Path "Registry::HKEY_USERS\${sid}_Classes"), processes: $(@(Get-CimInstance Win32_Process | Where-Object { (Invoke-CimMethod $_ -MethodName GetOwnerSid -ErrorAction SilentlyContinue).Sid -eq $sid } | ForEach-Object Name) -join ',')"
    Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid" -ErrorAction SilentlyContinue | Format-List ProfileImagePath, State, RefCount, Flags
}
function Remove-It { try { Get-CimInstance Win32_UserProfile -Filter "SID='$sid'" | Remove-CimInstance -ErrorAction Stop; Say 'REMOVED' } catch { Say "NOT REMOVED: $($_.Exception.GetType().Name) $($_.Exception.Message) $('0x{0:X8}' -f $_.Exception.HResult)" } }
Part 'Set up and log in' {
    [void](New-Item -ItemType Directory -Force $S); Copy-Item "$Given\windows\Prepare-ProvasetTarget.ps1" $S
    Use-Script "-Key '$key' -From $address"; Check ($Code -eq 0) "the set-up ($Code)"
    $script:sid = (Get-LocalUser provaset).SID.Value
    Show-Profile 'before the first login'
    [void](Set-HostKey $address); $r = Read-Machine $address ''; Check ($r.Code -eq 0) "a login: $($r.Err.Trim())"
    Show-Profile 'right after it'; Remove-It
    Start-Sleep 30; Show-Profile '30 seconds later'; Remove-It
    Restart-Service sshd; Start-Sleep 3; Show-Profile 'after a restart of the service'; Remove-It
    Stop-Service sshd; Start-Sleep 3; Show-Profile 'after a stop of the service'; Remove-It
    Native 'reg.exe' @('unload', "HKU\${sid}_Classes"); Native 'reg.exe' @('unload', "HKU\$sid"); Show-Profile 'after reg unload'; Remove-It
    Show-Profile 'at the end'; "folder: $(Test-Path C:\Users\provaset)"
    Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Microsoft-Windows-User Profiles Service' } -MaxEvents 8 -ErrorAction SilentlyContinue | ForEach-Object { "$($_.TimeCreated.ToString('HH:mm:ss')) $($_.Id) $($_.Message -replace '\s+', ' ')" }
}
exit 0
