# What only a real Windows can answer: what a thief of the key gets, what an ordinary user of the machine can do,
# a second run, a restart of the service, and what stays after -Undo when others have worked on the machine.
. "$PSScriptRoot\common.ps1"
$address = Get-OwnAddress
$key = New-Keys
function Use-Script { param([string]$More, [string]$Answer = 'yes') Start-Owner "powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File '$Script' $More" $Answer }

Part '1. Set up' {
    if (-not (Test-Path "$HOME\Downloads")) { [void](New-Item -ItemType Directory "$HOME\Downloads") }
    Copy-Item "$Given\windows\Prepare-ProvasetTarget.ps1" "$HOME\Downloads\"
    $lines = Get-PageLines 0 $key $address
    foreach ($l in $lines[0..2]) { Start-Owner $l }
    Copy-Item "$Lab\Save-MachineState.ps1" $S
    Save-State 'before'
    Start-Owner $lines[3] 'yes'
    Check ($Code -eq 0) "the set-up ends with 0 ($Code)"
    $print = Set-HostKey $address
    Check ([bool]$print) "the SSH server answers: $print"
}

$at = "provaset@$address"
$Refused = '-----PROVASET REFUSED-----'
Part '2. The thief of the key: commands' {
    $ask = 'facts-' + '0123456789abcdef' * 2
    $r = Try-Ssh "$at $ask"; Check ($r.Code -eq 0 -and $r.Out -match "^-----BEGIN PROVASET FACTS 2 0123456789abcdef0123456789abcdef \S+ ok-----") 'the one right question gets the document'
    foreach ($c in '', 'whoami', 'cmd.exe', 'facts', "$ask;whoami", "$ask && whoami", "$ask | whoami", '"& whoami"', '"" & whoami', 'powershell.exe -Command whoami', '%COMSPEC%', '$(whoami)', '^&whoami', '`"&whoami&`"', ('x' * 5000)) {
        $r = Try-Ssh "$at $c"
        $clean = $r.Out.Trim() -eq $Refused -and $r.Code -eq 3
        Check $clean "asked for '$(if ($c.Length -gt 60) { "$($c.Length) signs" } else { $c })': refused"
        if (-not $clean) { Show $r 8 }
    }
    foreach ($c in '-tt', '-tt -o RequestTTY=force') { $r = Try-Ssh "$c $at" 30; Show $r 8; Check ($r.Out.Trim() -in '', $Refused -and $r.Out -notmatch 'Microsoft Windows|>') "a terminal ($c)" }
    foreach ($c in '-s', '-tt -s') { foreach ($sub in 'sftp', 'powershell', 'netconf') { $r = Try-Ssh "$c $at $sub" 30; $ok = $r.Out.Trim() -in '', $Refused; Check $ok "the subsystem $sub ($c)"; if (-not $ok) { Show $r 8 } } }
}
Part '3. The thief of the key: files' {
    Set-Content "$Work\batch" "ls`r`nget C:/Windows/win.ini $Work/stolen.ini`r`nput $Work/batch C:/Users/Public/planted`r`n"
    $r = Try-Ssh "-b $Work\batch $at" 30 '' 'key' 'sftp.exe'; Show $r 8
    Check ($r.Code -ne 0 -and -not (Test-Path "$Work\stolen.ini") -and -not (Test-Path C:\Users\Public\planted)) 'sftp gets and puts nothing'
    foreach ($o in '-O', '-s') {
        $r = Try-Ssh "$o ${at}:C:/Windows/win.ini $Work\stolen.ini" 30 '' 'key' 'scp.exe'; Show $r 5
        Check (-not (Test-Path "$Work\stolen.ini")) "scp $o gets nothing"
        $r = Try-Ssh "$o $Work\batch ${at}:C:/Users/Public/planted" 30 '' 'key' 'scp.exe'
        Check (-not (Test-Path C:\Users\Public\planted)) "scp $o puts nothing"
    }
}
function Test-Forward {
    # Opens ssh with a forwarding in the background, and asks through it
    param([string]$Words, [int]$Port, [string]$What)
    $p = Start-Process "$env:SystemRoot\System32\OpenSSH\ssh.exe" "-F NUL -i $Work\key -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=$Work\known_hosts -N $Words $at" -PassThru -WindowStyle Hidden -RedirectStandardError "$Work\forward.txt" -RedirectStandardOutput "$Work\forward-out.txt"
    Start-Sleep -Seconds 4
    $got = ''
    try { $c = New-Object Net.Sockets.TcpClient('127.0.0.1', $Port); $c.ReceiveTimeout = 4000; $b = New-Object byte[] 64; $n = $c.GetStream().Read($b, 0, 64); $got = [Text.Encoding]::ASCII.GetString($b, 0, $n); $c.Close() } catch { $got = '' }
    if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force }
    Start-Sleep -Milliseconds 500
    Get-Content "$Work\forward.txt" | Select-Object -First 4 | ForEach-Object { "   err: $_" }
    Check ($got -eq '') "$What`: nothing comes through ('$got')"
}
Part '4. The thief of the key: connections through the machine' {
    Test-Forward "-L 9001:127.0.0.1:22" 9001 'local forwarding to its own port 22'
    Test-Forward "-R 9002:127.0.0.1:22" 9002 'remote forwarding'
    Test-Forward "-D 9003" 9003 'a proxy'
    $r = Try-Ssh "-W 127.0.0.1:445 $at" 20; Check ($r.Code -ne 0 -and -not $r.Out) "-W to the files service: $($r.Err.Trim())"
}
Part '5. Variables, other keys, passwords, other accounts' {
    $r = Try-Ssh "-o SetEnv=`"COR_ENABLE_PROFILING=1 COR_PROFILER=x PSModulePath=C:\Users\Public`" $at whoami"; Show $r 4
    Check ($r.Out.Trim() -eq $Refused) 'variables from outside change nothing that can be seen'
    Native "$env:SystemRoot\System32\OpenSSH\sshd.exe" @('-T', '-C', "user=provaset,host=$address,addr=$address,laddr=$address,lport=22") | Where-Object { $_ -match '^(acceptenv|forcecommand|permittty|disableforwarding|allowtcpforwarding|authenticationmethods|passwordauthentication|maxsessions|authorizedkeysfile|trustedusercakeys|authorizedkeyscommand|allowusers|allowgroups|subsystem|chrootdirectory|hostkey|port) ' }
    $r = Try-Ssh $at 30 '' 'other'; Show $r 3; Check ($r.Code -eq 255) 'another key is refused'
    $r = Try-Ssh "-o PubkeyAuthentication=no $at" 30; Show $r 3; Check ($r.Code -eq 255 -and $r.Err -notmatch 'assword:') 'without a key: refused, and no password is asked for'
    foreach ($who in $env:USERNAME, 'Administrator', 'PROVASET', 'provaset\x', '.\provaset') { $r = Try-Ssh "-l `"$who`" $address whoami" 30; Check ($r.Out.Trim() -in '', $Refused) "as $who`: $($r.Code) $($r.Out.Trim()) $($r.Err.Trim())" }
    $r = Try-Ssh 'provaset@127.0.0.1 whoami' 30; Show $r 3; Check ($r.Code -eq 255) 'the right key from 127.0.0.1, which is not behind -From: refused'
}
Part '6. An ordinary user of the machine' {
    $word = 'Lab-' + [guid]::NewGuid().ToString('N').Substring(0, 12) + '!A'
    Native 'net.exe' @('user', 'mallory', $word, '/add') | Out-Null
    [void](New-Item -ItemType Directory -Force C:\mallory); Native 'icacls.exe' @('C:\mallory', '/grant', 'mallory:(OI)(CI)F') | Out-Null
    Set-Content C:\mallory\try.ps1 @'
$ErrorActionPreference = 'Continue'
function Try-It { param([string]$What, [scriptblock]$Do) try { $r = & $Do; "DONE    $What $r" } catch { "refused $What ($($_.Exception.GetType().Name))" } }
Try-It 'I am' { whoami; (whoami /groups | Select-String 'S-1-5-32-54[45]') }
foreach ($f in 'C:\Program Files\ProvasetSetup\Prepare-ProvasetTarget.ps1', 'C:\Program Files\Provaset\Save-ProvasetFacts.ps1', 'C:\Program Files\Provaset\Read-ProvasetFacts.ps1', 'C:\Program Files\Provaset\before.json', 'C:\ProgramData\Provaset\facts.json', 'C:\ProgramData\ssh\sshd_config', 'C:\ProgramData\ssh\provaset_authorized_keys') {
    Try-It "append to $f" { [IO.File]::AppendAllText($f, "x") }
    Try-It "delete $f" { [IO.File]::Delete($f); if (-not (Test-Path $f)) { 'IT IS GONE' } }
}
foreach ($d in 'C:\Program Files\Provaset', 'C:\ProgramData\Provaset', 'C:\ProgramData\ssh', 'C:\Program Files\ProvasetSetup') { Try-It "a new file in $d" { [IO.File]::WriteAllText("$d\planted.txt", 'x') }; Try-It "rename $d" { [IO.Directory]::Move($d, "$d-old") } }
Try-It 'read the facts' { ([IO.File]::ReadAllText('C:\ProgramData\Provaset\facts.json')).Length }
Try-It 'read the key file' { ([IO.File]::ReadAllText('C:\ProgramData\ssh\provaset_authorized_keys')).Length }
Try-It 'read the host key' { ([IO.File]::ReadAllText('C:\ProgramData\ssh\ssh_host_ed25519_key')).Length }
Try-It 'start the task' { Start-ScheduledTask -TaskPath \Provaset\ -TaskName Facts -ErrorAction Stop }
Try-It 'change the task' { Disable-ScheduledTask -TaskPath \Provaset\ -TaskName Facts -ErrorAction Stop }
Try-It 'see the task' { (schtasks /query /tn \Provaset\Facts 2>&1 | Out-String) -replace '\s+', ' ' }
Try-It 'stop sshd' { Stop-Service sshd -ErrorAction Stop }
'END'
'@
    $c = New-Object pscredential('mallory', (ConvertTo-SecureString $word -AsPlainText -Force))
    $p = Start-Process powershell.exe '-NoProfile -ExecutionPolicy Bypass -File C:\mallory\try.ps1' -Credential $c -WorkingDirectory C:\mallory -PassThru -Wait -RedirectStandardOutput C:\mallory\out.txt -RedirectStandardError C:\mallory\err.txt
    Get-Content C:\mallory\out.txt, C:\mallory\err.txt
    $did = @(Get-Content C:\mallory\out.txt | Where-Object { $_ -match '^DONE ' -and $_ -notmatch 'I am|see the task' })
    Check ($did.Count -eq 0 -and (Get-Content C:\mallory\out.txt) -contains 'END') "an ordinary user can do nothing of this: $did"
    Native 'net.exe' @('user', 'mallory', '/delete') | Out-Null
}
Part '7. The service starts again, and the task runs again' {
    Restart-Service sshd; $r = Read-Machine $address ''; Check ($r.Code -eq 0) 'the scanner gets in after a restart of the service'
    $was = (Get-Content C:\ProgramData\Provaset\facts.json | Select-String collected_at).Line
    Start-Sleep 2; Start-ScheduledTask -TaskPath \Provaset\ -TaskName Facts
    $t = [Diagnostics.Stopwatch]::StartNew()
    for ($i = 0; $i -lt 90 -and (Get-Content C:\ProgramData\Provaset\facts.json | Select-String collected_at).Line -eq $was; $i++) { Start-Sleep 2 }
    Check ((Get-Content C:\ProgramData\Provaset\facts.json | Select-String collected_at).Line -ne $was) "the task writes new facts in $('{0:N0}' -f $t.Elapsed.TotalSeconds) s"
    Native 'icacls.exe' @('C:\ProgramData\Provaset\facts.json')
    Get-ScheduledTaskInfo -TaskPath \Provaset\ -TaskName Facts | Format-List LastRunTime, LastTaskResult, NextRunTime
    Use-Script '-Check' ''; Check ($Code -eq 0) "-Check after it ($Code)"
}
Part '8. A second run, for another key and another address' {
    $second = ((Get-Content "$Work\other.pub") -split ' ')[0..1] -join ' '
    Use-Script "-Key '$second' -From '$address,192.0.2.0/24'"
    Check ($Code -eq 0) "the second run ($Code)"
    $r = Try-Ssh "$at whoami" 30 '' 'other'; Check ($r.Out.Trim() -eq $Refused) 'the new key gets in'
    $r = Try-Ssh "$at whoami" 30; Check ($r.Code -eq 255) 'the old key does not'
    Use-Script '-Check' ''; Check ($Code -eq 0) "-Check after the second run ($Code)"
}
Part '9. Take it back' {
    Start-Owner "$(Get-PageLines 1 $key $address)" 'yes'
    Check ($Code -eq 0) "-Undo ($Code)"
    Save-State 'after' 'before'
    Use-Script '-Undo'; Check ($Code -eq 0 -and "$Said" -match 'Nothing to do') 'a second -Undo has nothing to do'
}
Say "$Bad wrong"
exit $(if ($Bad) { 1 } else { 0 })
