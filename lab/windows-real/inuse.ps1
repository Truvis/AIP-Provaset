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
    foreach ($u in 'boss', 'worker') { [void](New-Person $u) }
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
Part '2b. The tries of a thief with an account that may do everything: do they show something at all?' {
    Set-Content "$Work\batch" "ls`r`nget C:/Windows/win.ini $Work/stolen.ini`r`n"
    $r = Try-Ssh "-b $Work\batch boss@$address" 30 '' 'other' 'sftp.exe'; Check (Test-Path "$Work\stolen.ini") "control: sftp gets a file ($($r.Code))"; Remove-Item "$Work\stolen.ini" -ErrorAction SilentlyContinue
    $r = Try-Ssh "-O boss@${address}:C:/Windows/win.ini $Work\stolen.ini" 30 '' 'other' 'scp.exe'; Check (Test-Path "$Work\stolen.ini") "control: scp gets a file ($($r.Code))"; Remove-Item "$Work\stolen.ini" -ErrorAction SilentlyContinue
    $r = Try-Ssh "-tt boss@$address" 20 "whoami`r`nexit`r`n" 'other'; Show $r 12; Check ($r.Out -match 'boss|Microsoft Windows') 'control: a terminal opens'
    foreach ($w in @('-L 9001:127.0.0.1:22', 9001), @('-R 9002:127.0.0.1:22', 9002)) {
        $p = Start-Process "$env:SystemRoot\System32\OpenSSH\ssh.exe" "-F NUL -i $Work\other -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=$Work\known_hosts -N $($w[0]) boss@$address" -PassThru -WindowStyle Hidden
        Start-Sleep -Seconds 4; $got = ''
        try { $c = New-Object Net.Sockets.TcpClient('127.0.0.1', $w[1]); $c.ReceiveTimeout = 4000; $b = New-Object byte[] 64; $n = $c.GetStream().Read($b, 0, 64); $got = [Text.Encoding]::ASCII.GetString($b, 0, $n).Trim(); $c.Close() } catch { $got = '' }
        if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force }
        Check ($got -like 'SSH-2.0*') "control: $($w[0]) brings something through: $got"
    }
    # Does the SSH server of Windows take variables from outside at all?
    $t = [IO.File]::ReadAllText($config); [IO.File]::WriteAllText($config, "AcceptEnv LAB_* COR_*`r`n$t"); Restart-Service sshd; Start-Sleep 2
    $r = Try-Ssh "-o SetEnv=`"LAB_X=1 COR_PROFILER=x`" boss@$address `"set LAB & set COR`"" 30 '' 'other'; Say "LEARNED variables with AcceptEnv for everybody: '$($r.Out.Trim() -replace '\s+', ' ')'"
    $r = Try-Ssh "provaset@$address whoami" 30; Check ($r.Out -match 'REFUSED') 'the scan account with AcceptEnv for everybody'
    # The program of the scan account says for a moment which variables it got
    $program = 'C:\Program Files\Provaset\Send-ProvasetFacts.ps1'; $bytes = [IO.File]::ReadAllBytes($program)
    [IO.File]::WriteAllText($program, "[Console]::Out.Write('GOT ' + [string]::Join(' ', @(Get-ChildItem env: | Where-Object { `$_.Name -match '^(LAB_|COR_|SSH_ORIGINAL)' } | ForEach-Object { `$_.Name })))`n")
    $r = Try-Ssh "-o SetEnv=`"LAB_X=1 COR_PROFILER=x`" provaset@$address whoami" 30; Check ($r.Out.Trim() -eq 'GOT SSH_ORIGINAL_COMMAND') "no variable reaches the program of the scan account, although the server takes them for everybody: $($r.Out.Trim())"
    [IO.File]::WriteAllBytes($program, $bytes)
    Use-Script '-Check' ''; Say "LEARNED -Check with AcceptEnv for everybody ends with $Code"
    [IO.File]::WriteAllText($config, $t); Restart-Service sshd; Start-Sleep 1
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
    $plain = { param($s) $s -replace '^O:.*?D:', 'D:' }
    Check ((& $plain (Get-Acl $config).Sddl) -eq (& $plain $WasRights)) "their rights are the same: $WasRights and $((Get-Acl $config).Sddl)"
    Test-Others 'after -Undo'
    Save-State 'after' 'before'
}
Say "$Bad wrong"
exit $(if ($Bad) { 1 } else { 0 })
