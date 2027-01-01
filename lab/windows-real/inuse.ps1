# An SSH server that others use: an administrator and an ordinary user log in over SSH before, after the set-up and
# after -Undo, and its settings are the same bytes at the end. The settings are made like those of a real company.
. "$PSScriptRoot\common.ps1"
$address = Get-OwnAddress
$key = New-Keys
$config = 'C:\ProgramData\ssh\sshd_config'
function Use-Script { param([string]$More, [string]$Answer = 'yes') Start-Owner "powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File '$Script' $More" $Answer }
function Test-Others {
    param([string]$When)
    $r = Try-Ssh "boss@$address whoami" 40 '' 'other'; Check ($r.Out -match '\\boss') "$When`: an administrator gets in: $($r.Out.Trim()) $($r.Err.Trim())"
    $r = Try-Ssh "worker@$address whoami" 60 '' 'other'; Check ($r.Out -match '\\worker') "$When`: an ordinary user gets in: $($r.Out.Trim()) $($r.Err.Trim())"
}
Part '1. Somebody uses SSH here' {
    Copy-Item "$Given\windows\Prepare-ProvasetTarget.ps1" "$HOME\Downloads\" -ErrorAction SilentlyContinue
    [void](New-Item -ItemType Directory -Force $S); Copy-Item "$Given\windows\Prepare-ProvasetTarget.ps1", "$Lab\Save-MachineState.ps1" $S
    if (-not (Get-Service sshd -ErrorAction SilentlyContinue)) { Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0 | Format-List }
    Set-Service sshd -StartupType Automatic; Start-Service sshd
    foreach ($u in 'boss', 'worker') { Native 'net.exe' @('user', $u, ('Lab-' + [guid]::NewGuid().ToString('N').Substring(0, 10) + '!A'), '/add') | Out-Null }
    Add-LocalGroupMember -SID S-1-5-32-544 -Member boss; Add-LocalGroupMember -SID S-1-5-32-545 -Member worker -ErrorAction SilentlyContinue
    Get-LocalGroup | Where-Object Name -like 'OpenSSH*' | ForEach-Object { Add-LocalGroupMember -SID $_.SID -Member worker }
    # Their keys: for administrators in one list of the machine, for the others in a place of the company
    Copy-Item "$Work\other.pub" C:\ProgramData\ssh\administrators_authorized_keys; Native 'icacls.exe' @('C:\ProgramData\ssh\administrators_authorized_keys', '/inheritance:r', '/grant', 'Administrators:F', '/grant', 'SYSTEM:F') | Out-Null
    Copy-Item "$Work\other.pub" C:\ProgramData\ssh\worker_keys; Native 'icacls.exe' @('C:\ProgramData\ssh\worker_keys', '/inheritance:r', '/grant', 'Administrators:F', '/grant', 'SYSTEM:F') | Out-Null
    $t = [IO.File]::ReadAllText($config)
    $t = $t -replace '(?m)^Match Group administrators', "PasswordAuthentication no`r`nMatch User worker`r`n       AuthorizedKeysFile __PROGRAMDATA__/ssh/worker_keys`r`nMatch Group administrators"
    [IO.File]::WriteAllText($config, $t); Restart-Service sshd; Start-Sleep 2
    "host key: $(Set-HostKey $address)"
    Get-Content $config | Where-Object { $_ -and $_ -notmatch '^#' }
    $script:Was = (Get-FileHash $config).Hash; $script:WasRights = (Get-Acl $config).Sddl
    Test-Others 'before'
    Save-State 'before'
}
Part '2. The set-up beside them' {
    Use-Script "-Key '$key' -From $address"; Check ($Code -eq 0) "the set-up ($Code)"
    Test-Others 'after the set-up'
    $r = Read-Machine $address ''; Check ($r.Code -eq 0) "the scanner gets in: $($r.Err.Trim())"
    Save-State 'setup' 'before'
}
Part '3. A session of somebody is open while the script restarts the server' {
    $p = Start-Process "$env:SystemRoot\System32\OpenSSH\ssh.exe" "-F NUL -i $Work\other -o IdentitiesOnly=yes -o BatchMode=yes -o UserKnownHostsFile=$Work\known_hosts boss@$address `"ping -n 90 127.0.0.1`"" -PassThru -WindowStyle Hidden -RedirectStandardOutput "$Work\ping.txt" -RedirectStandardError "$Work\ping-err.txt"
    Start-Sleep 5; "open: $(-not $p.HasExited)"
    Use-Script "-Key '$key' -From $address"; Check ($Code -eq 0) "a second run ($Code)"
    Say "the open session of the administrator is still there after the restart of the server: $(-not $p.HasExited), lines: $(@(Get-Content "$Work\ping.txt").Count)"
    if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force }
}
Part '4. Take it back' {
    Use-Script '-Undo'; Check ($Code -eq 0) "-Undo ($Code)"
    Check ((Get-FileHash $config).Hash -eq $Was) 'the settings are the same, byte for byte'
    Check ((Get-Acl $config).Sddl -eq $WasRights) "their rights are the same: $WasRights and $((Get-Acl $config).Sddl)"
    Test-Others 'after -Undo'
    Save-State 'after' 'before'
}
Say "$Bad wrong"
exit $(if ($Bad) { 1 } else { 0 })
