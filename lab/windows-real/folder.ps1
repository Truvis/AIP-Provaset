# A folder of the scan account that Windows no longer holds, as after a restart: -Undo takes it away.
. "$PSScriptRoot\common.ps1"
function Use-Script { param([string]$More, [string]$Answer = 'yes') Start-Owner "powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File '$Script' $More" $Answer }
Part 'A folder that is left' {
    [void](New-Item -ItemType Directory -Force $S); Copy-Item "$Given\windows\Prepare-ProvasetTarget.ps1" $S
    $c = New-Person 'provaset'; $d = New-Person 'provaset2'; $sid = (Get-LocalUser provaset).SID.Value
    foreach ($x in $c, $d) { $p = Start-Process "$env:SystemRoot\System32\cmd.exe" '/c whoami' -Credential $x -LoadUserProfile -WorkingDirectory C:\ -PassThru -Wait }
    for ($i = 0; $i -lt 30 -and (Get-CimInstance Win32_UserProfile -Filter "SID='$sid'").Loaded; $i++) { Start-Sleep 2 }
    Get-CimInstance Win32_UserProfile | Where-Object LocalPath -like '*provaset*' | Format-Table LocalPath, Loaded, SID
    Check (Test-Path C:\Users\provaset) 'the folder is there'
    Use-Script '-Undo'; Check ("$Said" -match 'Nothing to do' -and (Test-Path C:\Users\provaset)) 'while the account is there, it is the one of somebody and stays'
    Remove-LocalUser provaset
    Use-Script '-Undo' 'no'; Check ($Code -eq 1 -and (Test-Path C:\Users\provaset)) 'no is no'
    Use-Script '-Undo'; Check ($Code -eq 0 -and -not (Test-Path C:\Users\provaset)) "-Undo takes it away ($Code)"
    Check (Test-Path C:\Users\provaset2) 'the folder of another account with a name like it stays'
}
Say "$Bad wrong"
exit $(if ($Bad) { 1 } else { 0 })
