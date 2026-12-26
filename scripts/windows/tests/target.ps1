# Runs Prepare-ProvasetTarget.ps1 against a played machine, in PowerShell 7 on Linux with a real sshd that reads the settings.
# test_target.py starts it in a container without a network. It shows that the logic holds, that everything is taken back
# and that nobody else is locked out. It does not show that the commands work on Windows.
param([string]$Out = '/out', [string]$Only = '', [switch]$Long)
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$script:bad = 0
function Check { param([bool]$Good, [string]$What) if ($Good) { "ok   $What" } else { "FAIL $What"; $script:bad++ } }

$source = [IO.File]::ReadAllText("$(Split-Path $here)/Prepare-ProvasetTarget.ps1")
$mark = '# --- words ---'
if (@([regex]::Matches($source, "(?m)^$mark")).Count -ne 1) { throw 'the mark for the played machine is not there' }
$script = "$Out/Prepare.ps1"
[IO.File]::WriteAllText($script, $source.Replace("$mark", ". $here/target_fakes.ps1`n$mark"))
[void](New-Item -ItemType Directory -Force /var/empty)
if (-not (Test-Path /etc/ssh/ssh_host_ed25519_key)) { & ssh-keygen -A | Out-Null }
& ssh-keygen -q -t ed25519 -N '' -f /tmp/other_key | Out-Null

$Key = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIhC6lxbZ3PgW4lQBQhu9hJ5rVPnRr4y3qB1D5m0Zk7X provaset'
$From = '192.0.2.10'
$Fine = @{ Key = $Key; From = $From; Yes = $true }

function New-Machine {
    # A Windows 11 without an SSH server
    return @{
        admin = $true; shell = @('FullLanguage', $false, 5); me = 'erika.mustermann'; policy = 'Undefined'; build = '26300'; product = 1
        service = $null; capability = 'NotPresent'; source = 'ok'; hates_block = $false; active = ''; other_server = $false; registry = @{}
        files = @{}; acl = @{ 'C:\Program Files' = (Copy-Acl $AdminsOnly); 'C:\ProgramData' = @{ owner = 'S-1-5-18'; rules = @(@('Allow', 'S-1-5-32-545', 6), @('Allow', 'S-1-5-18', 2032127)) } }
        folders = @{ 'C:\Program Files' = $true; 'C:\ProgramData' = $true }
        users = @{ 'erika.mustermann' = @{ sid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'; about = ''; enabled = $true } }; profiles = @(); profile_in_use = $false
        # The names are those of a German Windows
        groups = @{ Administratoren = @{ sid = 'S-1-5-32-544'; members = @('S-1-5-21-1111111111-2222222222-3333333333-1001') }; Benutzer = @{ sid = 'S-1-5-32-545'; members = @('S-1-5-11') } }
        rules = @{}; tasks = @{}; taskfolder = $false; reading = 'ok'; secedit = 'ok'; changes = 0
        rights = @{ SeDenyInteractiveLogonRight = @('Gast', '*S-1-5-32-546'); SeDenyRemoteInteractiveLogonRight = @(); SeNetworkLogonRight = @('*S-1-1-0', '*S-1-5-32-544') }
    }
}
function Set-Server {
    # The same with an SSH server that is there
    param($Machine, [string]$Config, [string]$Start, [bool]$Runs)
    $global:M = $Machine
    $Machine.capability = 'Installed'
    $Machine.service = @{ path = 'C:\Windows\System32\OpenSSH\sshd.exe'; start = 'Manual'; state = 'Stopped' }
    $Machine.rules['OpenSSH-Server-In-TCP'] = @{ enabled = 'True'; port = 22; from = @('Any') }
    $ssh = 'C:\ProgramData\ssh'
    if ($Config) { $Machine.folders[$ssh] = $true; $Machine.acl[$ssh] = Copy-Acl $AdminsOnly; Set-Played "$ssh\sshd_config" ([Text.Encoding]::Latin1.GetBytes($Config)); Start-Played }
    if (-not $Runs) { $Machine.service.state = 'Stopped'; $Machine.active = '' }
    $Machine.service.start = $Start
    $Machine.changes = 0
    return $Machine
}
# The functions of the played machine are needed here too.
. "$here/target_fakes.ps1"

function Get-Picture { param($Machine) $m = $Machine.Clone(); $m.Remove('changes'); return ConvertTo-Json -Depth 9 -Compress (Get-Sorted $m) }
function Get-Sorted {
    param($Value)
    if ($Value -is [System.Collections.IDictionary]) { $o = [ordered]@{}; foreach ($k in ($Value.Keys | Sort-Object)) { $o[$k] = Get-Sorted $Value[$k] }; return $o }
    if ($Value -is [array]) { return , @($Value | ForEach-Object { , (Get-Sorted $_) }) }
    return $Value
}
function Copy-Machine { param($Machine) return ConvertFrom-Json -AsHashtable (ConvertTo-Json -Depth 9 $Machine) }
function Invoke-Script {
    param($Machine, [hashtable]$Words, [int]$FailAt = 0, $Answer = $null)
    $global:M = $Machine; $global:M.changes = 0; $global:FailAt = $FailAt; $global:Answer = $Answer; $global:Log = New-Object System.Collections.ArrayList; $global:Waited = 0; $global:Password = ''
    $text = (& $script @Words 6>&1 2>&1 | Out-String)
    $r = @{ Code = $LASTEXITCODE; Text = $text; Changes = $global:M.changes }
    if ($global:Password) { $script:Passwords += $global:Password }
    foreach ($word in @('PVS-HOST') + $script:Passwords) { if ($text.Contains($word) -or (Get-Picture $global:M).Contains($word)) { "FAIL a secret or a name comes out: $($word.Substring(0, 4))..."; $script:bad++ } }
    return $r
}
$script:Passwords = @()
function Get-Text { param([string]$Path) $b = Get-PvtBytes $Path; if ($null -eq $b) { return '' }; return [Text.Encoding]::Latin1.GetString($b) }
function Get-Effective {
    # What the real sshd makes of the settings for somebody
    param([string]$User, [string]$From = '192.0.2.10')
    return @((Invoke-Real -Words '-T', '-f', 'C:\ProgramData\ssh\sshd_config', '-C', "user=$User,host=x,addr=$From,laddr=192.0.2.1,lport=22" -Path 'C:\ProgramData\ssh\sshd_config').Lines)
}

$Custom = "Port 2222`nPasswordAuthentication no`n# K$([char]0xFC)che`nAuthorizedKeysFile .ssh/authorized_keys`nSubsystem sftp sftp-server.exe`n  match user backup`n    PasswordAuthentication yes`n    PermitTTY no`nMatch Group administrators`n    AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys"
$Server2025 = "AuthorizedKeysFile .ssh/authorized_keys`r`nAllowGroups administrators `"openssh users`"`r`nSubsystem sftp sftp-server.exe`r`nMatch Group administrators`r`n       AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys`r`n"
$Makers = [ordered]@{
    'a new Windows 11'                 = { New-Machine }
    'a server that others use'         = { Set-Server (New-Machine) $Custom 'Auto' $true }
    'Windows Server 2025, switched off' = { $m = New-Machine; $m.product = 3; $m.build = '26100'; $m.groups['OpenSSH Users'] = @{ sid = 'S-1-5-32-585'; members = @() }; $m = Set-Server $m $Server2025 'Disabled' $false; $m }
    'a server that never ran'          = { Set-Server (New-Machine) '' 'Manual' $false }
    'a server without a Match'         = { Set-Server (New-Machine) "PasswordAuthentication no`r`n" 'Auto' $true }
}
function Test-Part { param([string]$Name) return -not $Only -or $Only -eq $Name }

# 1. Set up, check, and take back. Afterwards it is the machine from before.
if (Test-Part 'round') {
    foreach ($name in $Makers.Keys) {
        $m = & $Makers[$name]
        $before = Get-Picture $m
        $global:M = $m
        $others = 'erika.mustermann', 'backup', 'nobody'
        $was = @{}; if ($m.files.ContainsKey('C:\ProgramData\ssh\sshd_config')) { foreach ($u in $others) { $was[$u] = "$(Get-Effective $u)" } }
        $used = $name -match 'others use|without a Match'

        $r = Invoke-Script $m $Fine
        Check ($r.Code -eq 0 -and $r.Text -match 'Done\. The scanner can read' -and $r.Text -notmatch 'BAD') "$name`: set up"
        if ($r.Code) { $r.Text }
        Check ($r.Text -match 'ED25519 +SHA256:0123456789abcdefghij') "$name`: the host key is shown for a comparison"
        $us = Get-Effective 'provaset'
        $program = 'forcecommand C:\Windows\system32\WindowsPowerShell\v1.0\powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "C:\Program Files\Provaset\Send-ProvasetFacts.ps1"'
        foreach ($line in $program, 'permittty no', 'disableforwarding yes', 'allowtcpforwarding no', 'authenticationmethods publickey', 'passwordauthentication no', 'authorizedkeysfile __PROGRAMDATA__/ssh/provaset_authorized_keys') { Check ($us -contains $line) "$name`: for the account counts $($line.Substring(0, [Math]::Min(60, $line.Length)))" }
        if ($used) { foreach ($u in $others) { Check ("$(Get-Effective $u)" -ceq $was[$u]) "$name`: nothing changes for $u" } }
        else { Check ((Get-Effective 'erika.mustermann') -contains 'allowusers provaset') "$name`: nobody else gets in" }
        Check ($m.rules['Provaset-SSH-In'].enabled -eq 'True' -and "$($m.rules['Provaset-SSH-In'].from)" -eq '192.0.2.10' -and $m.rules['Provaset-SSH-In'].port -eq $(if ($name -match 'others use') { 2222 } else { 22 })) "$name`: the port is open for the scanner"
        Check ($m.rules['OpenSSH-Server-In-TCP'].enabled -eq $(if ($used) { 'True' } else { 'False' })) "$name`: the rule for everybody is $(if ($used) { 'left alone' } else { 'switched off' })"
        $sid = $m.users.provaset.sid
        Check (@($m.groups.Values | Where-Object { $_.members -contains $sid } | ForEach-Object { $_.sid }) -join ' ' -eq $(if ($name -match '2025') { 'S-1-5-32-585' } else { '' })) "$name`: the account is in no group but the one for SSH"
        Check ($m.rights.SeDenyInteractiveLogonRight -contains "*$sid" -and $m.rights.SeDenyInteractiveLogonRight -contains 'Gast' -and $m.rights.SeDenyRemoteInteractiveLogonRight -contains "*$sid" -and $m.rights.SeNetworkLogonRight.Count -eq 2) "$name`: it may not sign in at the screen, and the other rights stay"
        Check ((Get-Text 'C:\ProgramData\ssh\provaset_authorized_keys') -ceq "restrict,from=`"192.0.2.10`" $($Key.Replace(' provaset', '')) provaset-scanner`n") "$name`: one key, from one address"
        foreach ($p in 'C:\ProgramData\ssh\provaset_authorized_keys', 'C:\Program Files\Provaset', 'C:\Program Files\Provaset\Send-ProvasetFacts.ps1', 'C:\ProgramData\Provaset', 'C:\ProgramData\Provaset\facts.json') {
            $write = @($m.acl[$p].rules | Where-Object { $_[1] -notin 'S-1-5-18', 'S-1-5-32-544' -and ($_[2] -band 0xD0156) })
            $see = @($m.acl[$p].rules | Where-Object { $_[1] -notin 'S-1-5-18', 'S-1-5-32-544' } | ForEach-Object { $_[1] })
            Check ($write.Count -eq 0 -and "$see" -eq $(if ($p -match 'authorized') { '' } else { $sid }) -and $m.acl[$p].owner -eq 'S-1-5-32-544') "$name`: only administrators write $p"
        }
        foreach ($p in 'Read', 'Save', 'Send') { Check ((Get-Text "C:\Program Files\Provaset\$p-ProvasetFacts.ps1") -ceq [IO.File]::ReadAllText("$here/../$p-ProvasetFacts.ps1")) "$name`: $p-ProvasetFacts.ps1 is the file of the repository" }
        $task = ([xml]$m.tasks['\Provaset\Facts'].xml).Task
        Check ($task.Principals.Principal.UserId -eq 'S-1-5-18' -and $task.Actions.Exec.Arguments -match '-File "C:\\Program Files\\Provaset\\Save-ProvasetFacts\.ps1"$' -and $task.Triggers.CalendarTrigger.Repetition.Interval -eq 'PT4H' -and $task.Settings.ExecutionTimeLimit -eq 'PT20M') "$name`: the task"
        Check ($m.service.start -eq 'Auto' -and $m.service.state -eq 'Running' -and $m.active -ceq $m.files['C:\ProgramData\ssh\sshd_config']) "$name`: the server runs with these settings"

        $done = Get-Picture $m
        $r = Invoke-Script $m @{ Check = $true }
        Check ($r.Code -eq 0 -and $r.Text -match 'Everything is right' -and (Get-Picture $m) -ceq $done) "$name`: -Check is content and changes nothing"

        # Again, with another key and another address
        $r = Invoke-Script $m @{ Key = $Key.Replace('IIhC6', 'IJhC6'); From = '198.51.100.7/24, 2001:db8::5'; Yes = $true }
        Check ($r.Code -eq 0 -and (Get-Text 'C:\ProgramData\ssh\provaset_authorized_keys') -match '^restrict,from="198\.51\.100\.0/24,2001:db8::5" ssh-ed25519 [A-Za-z0-9+/]+ provaset-scanner\n$' -and "$($m.rules['Provaset-SSH-In'].from)" -eq '198.51.100.0/24 2001:db8::5' -and @([regex]::Matches((Get-Text 'C:\ProgramData\ssh\sshd_config'), 'BEGIN PROVASET')).Count -eq 1) "$name`: a second run replaces the key and the address"

        $m.profiles = @($sid) # Windows made the folder of the account at the first login
        $r = Invoke-Script $m @{ Undo = $true; Yes = $true }
        $after = Get-Picture $m
        Check ($r.Code -eq 0 -and $r.Text -match 'What stays:') "$name`: -Undo"
        Check ($after -ceq $before) "$name`: after -Undo it is the machine from before"
        if ($after -cne $before) { $r.Text; $before; $after }
        $r = Invoke-Script $m @{ Undo = $true; Yes = $true }
        Check ($r.Code -eq 0 -and $r.Text -match 'Nothing to do' -and $r.Changes -eq 0) "$name`: a second -Undo has nothing to do"
        $r = Invoke-Script $m @{ Check = $true }
        Check ($r.Code -eq 3 -and $r.Text -match 'Nothing of Provaset is set up') "$name`: -Check says that nothing is set up"
    }
    Check (@($script:Passwords | Sort-Object -Unique).Count -eq $Makers.Count -and @($script:Passwords | Where-Object { $_ -cmatch '^[A-Za-z0-9_-]{64}Aa1-$' }).Count -eq $Makers.Count) 'each account has a password of its own with 68 signs, and none of them came out'
}

# 2. Every single change fails once. Whatever is left then, -Undo makes the machine from before.
if (Test-Part 'failures') {
    # The other two kinds of machines go the same ways. They are left out to save time, and -Long takes them too.
    foreach ($name in @($Makers.Keys | Select-Object -First $(if ($Long) { 99 } else { 3 }))) {
        $m = & $Makers[$name]
        $first = Copy-Machine $m
        $before = Get-Picture $m
        $all = (Invoke-Script $m $Fine).Changes
        $wrong = 0
        for ($n = 1; $n -le $all; $n++) {
            $m = Copy-Machine $first
            $r = Invoke-Script $m $Fine -FailAt $n
            $what = $global:Log[$n - 1]
            if ($r.Code -ne 2 -and $what -notmatch 'user rights|rights\.|sshd_config\.new') { $wrong++; "     change $n ($what) failed and the script says $($r.Code)" }
            if ($name -match 'others use' -and ($m.service.state -ne 'Running' -or $m.rules['OpenSSH-Server-In-TCP'].enabled -ne 'True')) { $wrong++; "     change $n ($what) failed, and the server that others use is gone" }
            $r = Invoke-Script $m @{ Undo = $true; Yes = $true }
            if ($r.Code -ne 0 -or (Get-Picture $m) -cne $before) { $wrong++; "     change $n ($what) failed, and -Undo leaves something: $($r.Code)"; $r.Text; if ($wrong -eq 1) { $before; Get-Picture $m } }
        }
        Check ($wrong -eq 0) "$name`: each of the $all changes failed once, and -Undo brought the machine from before back"

        # The same for -Undo: it can be started again.
        $m = Copy-Machine $first; [void](Invoke-Script $m $Fine); $ready = Copy-Machine $m
        $all = (Invoke-Script $m @{ Undo = $true; Yes = $true }).Changes
        $wrong = 0
        for ($n = 1; $n -le $all; $n++) {
            $m = Copy-Machine $ready
            $r = Invoke-Script $m @{ Undo = $true; Yes = $true } -FailAt $n
            $what = $global:Log[$n - 1]
            if ($r.Code -eq 0) { if ($r.Text -notmatch 'the empty folder "Provaset" in the Task Scheduler|the number of the account in the lists') { $wrong++; "     -Undo could not $what and does not say that it stays" }; continue }
            $r = Invoke-Script $m @{ Undo = $true; Yes = $true }
            if ($r.Code -ne 0 -or (Get-Picture $m) -cne $before) { $wrong++; "     -Undo failed at $n ($what), and a second one leaves something: $($r.Code)"; $r.Text; if ($wrong -eq 1) { $before; Get-Picture $m } }
        }
        Check ($wrong -eq 0) "$name`: -Undo failed at each of its $all changes once, and a second one finished it"
    }
}

# 3. What is refused, with a sentence, and nothing is changed.
if (Test-Part 'refusals') {
    $server = { param([string]$More) Set-Server (New-Machine) ("$More`r`n$Server2025".Replace("AllowGroups administrators `"openssh users`"`r`n", '')) 'Auto' $true }
    foreach ($try in @(
            @('no administrator', { $m = New-Machine; $m.admin = $false; $m }, @{}, 'no administrator rights'),
            @('PowerShell 7', { $m = New-Machine; $m.shell = @('FullLanguage', $false, 7); $m }, @{}, 'This is PowerShell 7'),
            @('32 bit', { $m = New-Machine; $m.shell = @('FullLanguage', $true, 5); $m }, @{}, '32 bit PowerShell'),
            @('Smart App Control', { $m = New-Machine; $m.shell = @('ConstrainedLanguage', $false, 5); $m }, @{}, 'Switch nothing off'),
            @('signed scripts only', { $m = New-Machine; $m.policy = 'AllSigned'; $m }, @{}, 'only signed scripts'),
            @('a domain controller', { $m = New-Machine; $m.product = 2; $m }, @{}, 'domain controller'),
            @('an old Windows', { $m = New-Machine; $m.build = '14393'; $m }, @{}, 'This one is older'),
            @('the name is taken', { $m = New-Machine; $m.users['Provaset'] = @{ sid = 'S-1-5-21-1-2-3-1009'; about = 'my own'; enabled = $true }; $m }, @{}, "There is an account 'provaset' already"),
            @('a folder of somebody', { $m = New-Machine; $m.folders['C:\ProgramData\Provaset'] = $true; $m.acl['C:\ProgramData\Provaset'] = Copy-Acl $AdminsOnly; $m.files['C:\ProgramData\Provaset\x'] = ''; $m }, @{}, 'There is a folder C:\\ProgramData\\Provaset already'),
            @('a folder that everybody can change', { $m = New-Machine; $m.folders['C:\ProgramData\Provaset'] = $true; $m.acl['C:\ProgramData\Provaset'] = @{ owner = 'S-1-5-21-1-2-3-1009'; rules = @() }; $m }, @{}, 'There is a folder C:\\ProgramData\\Provaset already'),
            @('another server on the port', { $m = New-Machine; $m.other_server = $true; $m }, @{}, 'Another program listens on port 22'),
            @('no such feature', { $m = New-Machine; $m.capability = 'none'; $m }, @{}, 'does not know the optional feature'),
            @('a service with options', { $m = & $server ''; $m.service.path = 'C:\Windows\System32\OpenSSH\sshd.exe -f D:\x'; $m }, @{}, 'options of its own'),
            @('a foreign service', { $m = & $server ''; $m.service.path = 'C:\cygwin\bin\cygrunsrv.exe'; $m }, @{}, 'not the SSH server of Windows'),
            @('a foreign shell', { $m = & $server ''; $m.registry['SOFTWARE\OpenSSH\DefaultShell'] = 'C:\Program Files\Git\bin\bash.exe'; $m }, @{}, 'in the shell'),
            @('AcceptEnv', { & $server 'AcceptEnv *' }, @{}, 'AcceptEnv is set'),
            @('DenyUsers', { & $server 'DenyUsers p*' }, @{}, 'DenyUsers keeps'),
            @('DenyGroups', { & $server 'DenyGroups users' }, @{}, 'DenyGroups keeps'),
            @('AllowGroups without us', { & $server 'AllowGroups administrators' }, @{}, 'AllowGroups lets only certain groups in'),
            @('a jail for everybody', { & $server 'ChrootDirectory C:/jail' }, @{}, 'ChrootDirectory is set'),
            @('host keys elsewhere', { & $server 'HostKey /tmp/other_key' }, @{}, 'host keys in another place'),
            @('a folder of the server that everybody can change', { $m = New-Machine; $m.folders['C:\ProgramData\ssh'] = $true; $m.acl['C:\ProgramData\ssh'] = Copy-Acl $m.acl['C:\ProgramData']; $m }, @{}, 'may change the folder C:\\ProgramData\\ssh'),
            @('the private key', { New-Machine }, @{ Key = '-----BEGIN OPENSSH ' + 'PRIVATE KEY-----' }, 'must never leave the scanner'),
            @('half a key', { New-Machine }, @{ Key = $Key.Substring(0, 70) }, 'takes the public key|not complete'),
            @('a key with a command', { New-Machine }, @{ Key = "command=`"x`" $Key" }, 'takes the public key'),
            @('a key with a second line', { New-Machine }, @{ Key = "$Key`nssh-ed25519 AAAA" }, 'takes the public key'),
            @('no key', { New-Machine }, @{ Key = '' }, '-Key is missing'),
            @('no address', { New-Machine }, @{ From = '' }, '-From is missing'),
            @('a name', { New-Machine }, @{ From = 'scanner.example.org' }, 'A name does not work here'),
            @('a short address', { New-Machine }, @{ From = '192.0.2' }, 'This is neither'),
            @('everybody', { New-Machine }, @{ From = '0.0.0.0/0' }, 'too many addresses'),
            @('all of IPv6', { New-Machine }, @{ From = '::/0' }, 'too many addresses'),
            @('a stroke too many', { New-Machine }, @{ From = '192.0.2.0/33' }, 'does not fit'),
            @('a quotation mark', { New-Machine }, @{ From = '192.0.2.1"' }, 'This is neither'))) {
        $m = & $try[1]
        $global:M = $m
        $before = Get-Picture $m
        $words = $Fine.Clone(); foreach ($k in $try[2].Keys) { $words[$k] = $try[2][$k] }
        $r = Invoke-Script $m $words
        Check ($r.Code -eq 2 -and $r.Text -match $try[3] -and $r.Text -match 'STOPPED. Nothing was changed' -and $r.Changes -eq 0 -and (Get-Picture $m) -ceq $before) "refused, and nothing is changed: $($try[0])"
        if ($r.Code -ne 2 -or $r.Changes) { $r.Text }
    }
    # Nobody says yes
    foreach ($answer in 'no', '', 'ja', 'maybe yes') {
        $m = New-Machine; $before = Get-Picture $m
        $r = Invoke-Script $m @{ Key = $Key; From = $From } -Answer $answer
        Check ($r.Code -eq 1 -and $r.Text -match 'Nothing was changed' -and (Get-Picture $m) -ceq $before) "the answer '$answer' changes nothing"
    }
    $m = New-Machine; $before = Get-Picture $m
    $r = Invoke-Script $m @{ Key = $Key; From = $From }
    Check ($r.Code -eq 2 -and $r.Text -match 'add -Yes' -and (Get-Picture $m) -ceq $before) 'without a person it says that -Yes is needed'
    $r = Invoke-Script $m @{ Key = $Key; From = $From; WhatIf = $true; Yes = $true }
    Check ($r.Code -eq 0 -and $r.Text -match 'It will:' -and $r.Text -match 'Windows Update' -and $r.Changes -eq 0 -and (Get-Picture $m) -ceq $before) '-WhatIf shows the list and changes nothing'
    [void](Invoke-Script $m $Fine); $ready = Get-Picture $m
    $r = Invoke-Script $m @{ Undo = $true; WhatIf = $true; Yes = $true }
    Check ($r.Code -eq 0 -and (Get-Picture $m) -ceq $ready) '-Undo -WhatIf changes nothing'
}

# 4. What can go wrong on the way.
if (Test-Part 'trouble') {
    foreach ($try in @('silent', 'does not say why'), @('refused', '0x800f0954'), @('restart', 'has to restart')) {
        $m = New-Machine; $before = Get-Picture $m; $m.source = $try[0]
        $r = Invoke-Script $m $Fine
        Check ($r.Code -eq 2 -and $r.Text -match $try[1] -and -not $m.users.ContainsKey('provaset') -and $m.rules.Count -eq 0) "Windows does not install the server ($($try[0])): nothing else happens"
        $clean = ConvertFrom-Json -AsHashtable (Get-Picture $m); $clean.source = 'ok'
        Check (((Get-Picture $clean) -ceq $before) -eq ($try[0] -ne 'restart') -and ($r.Text -match 'STOPPED. Nothing was changed') -eq ($try[0] -ne 'restart')) "Windows does not install the server ($($try[0])): $(if ($try[0] -eq 'restart') { 'the notes stay until after the restart' } else { 'it is the machine from before' })"
        [void](Invoke-Script $m @{ Undo = $true; Yes = $true }); $m.source = 'ok'
        Check ((Get-Picture $m) -ceq $before) "Windows does not install the server ($($try[0])): -Undo"
    }
    $m = Set-Server (New-Machine) $Custom 'Auto' $true; $m.hates_block = $true; $config = $m.files['C:\ProgramData\ssh\sshd_config']
    $r = Invoke-Script $m $Fine
    Check ($r.Code -eq 2 -and $r.Text -match 'Its old settings are back' -and $m.service.state -eq 'Running' -and $m.active -ceq $config) 'the server does not start with the block: the old settings are back and it runs'

    $m = New-Machine; $m.reading = 'fails'
    $r = Invoke-Script $m $Fine
    Check ($r.Code -eq 2 -and $r.Text -match 'BAD .*There are no facts: the reading failed with the word ManagementException') 'the task cannot read the facts: that is said'
    $m = New-Machine; $m.reading = 'hangs'
    $r = Invoke-Script $m $Fine
    Check ($r.Code -eq 2 -and $r.Text -match 'still runs' -and $global:Waited -eq 300) 'the task takes long: five minutes, and then a sentence'
    # The right line of the sentence repairs the folder, and then the set-up goes through.
    $m = New-Machine; $m.folders['C:\ProgramData\ssh'] = $true; $m.acl['C:\ProgramData\ssh'] = Copy-Acl $AdminsOnly; $before = Get-Picture $m
    $r = Invoke-Script $m $Fine
    Check ($r.Code -eq 0) 'a folder of the server that is there and empty is fine'
    $r = Invoke-Script $m @{ Undo = $true; Yes = $true }
    Check ($r.Code -eq 0 -and (Get-Picture $m) -ceq $before) 'the folder that was there stays, and what the server made in it goes'
    foreach ($how in 'missing', 'deaf') {
        $m = New-Machine; $m.secedit = $how
        $r = Invoke-Script $m $Fine
        Check ($r.Code -eq 0 -and $r.Text -match 'did not take the ban' -and $r.Text -match '  \?    ') "secedit is $($how): the set-up goes on and says so"
    }
    $m = New-Machine; [void](Invoke-Script $m $Fine); $m.groups.Administratoren.broken = $true
    $r = Invoke-Script $m @{ Check = $true }
    Check ($r.Code -eq 0 -and $r.Text -match 'nobody knows whether the account is one of them') 'a group that Windows cannot list is not taken for an empty one'

    # What -Check finds
    foreach ($try in @(
            @('the server is off', { param($m) $m.service.state = 'Stopped' }, 'does not run'),
            @('an administrator', { param($m) $m.groups.Administratoren.members += $m.users.provaset.sid }, 'It is an ADMINISTRATOR'),
            @('the block is gone', { param($m) Set-Played 'C:\ProgramData\ssh\sshd_config' ([Text.Encoding]::ASCII.GetBytes($DefaultConfig)) }, 'forcecommand is not'),
            @('a Match comes first', { param($m) Set-Played 'C:\ProgramData\ssh\sshd_config' ([Text.Encoding]::ASCII.GetBytes("Match all`n PermitTTY yes`n" + (Get-Text 'C:\ProgramData\ssh\sshd_config').Replace('AllowUsers', '#'))) }, "permittty is not 'no'"),
            @('AcceptEnv came later', { param($m) Set-Played 'C:\ProgramData\ssh\sshd_config' ([Text.Encoding]::ASCII.GetBytes("AcceptEnv LANG`n" + (Get-Text 'C:\ProgramData\ssh\sshd_config'))) }, 'AcceptEnv is set'),
            @('a second key', { param($m) Set-Played 'C:\ProgramData\ssh\provaset_authorized_keys' ([Text.Encoding]::ASCII.GetBytes((Get-Text 'C:\ProgramData\ssh\provaset_authorized_keys') * 2)) }, 'list of keys of the account is missing or was changed'),
            @('others may write the facts', { param($m) $m.acl['C:\ProgramData\Provaset'].rules += , @('Allow', 'S-1-5-32-545', 2) }, 'Somebody who is no administrator may change the file with the facts'),
            @('the folder of the programs has another owner', { param($m) $m.acl['C:\Program Files\Provaset'].owner = 'S-1-5-21-1-2-3-1001' }, 'may change the programs'),
            @('a program was changed', { param($m) Set-Played 'C:\Program Files\Provaset\Save-ProvasetFacts.ps1' ([byte[]]@(65)) }, 'from another version: Save-ProvasetFacts.ps1'),
            @('the rule is off', { param($m) $m.rules['Provaset-SSH-In'].enabled = 'False' }, 'rule of the firewall'),
            @('the task is gone', { param($m) $m.tasks.Remove('\Provaset\Facts') }, 'The task is missing'),
            @('old facts', { param($m) Set-Played 'C:\ProgramData\Provaset\facts.json' ([Text.Encoding]::ASCII.GetBytes('{ "collected_at": "2026-01-01T00:00:00Z" }')); $m.tasks['\Provaset\Facts'].last = 5 }, 'too old: the task ended with the number 5'))) {
        $m = New-Machine; [void](Invoke-Script $m $Fine); $global:M = $m; & $try[1] $m; $was = Get-Picture $m
        $r = Invoke-Script $m @{ Check = $true }
        Check ($r.Code -eq 3 -and $r.Text -match "BAD .*$($try[2])" -and (Get-Picture $m) -ceq $was) "-Check finds: $($try[0])"
    }

    # -Undo after somebody else has worked on the machine
    $m = Set-Server (New-Machine) $Custom 'Auto' $true; [void](Invoke-Script $m $Fine); $global:M = $m
    Set-Played 'C:\ProgramData\ssh\sshd_config' ([Text.Encoding]::Latin1.GetBytes((Get-Text 'C:\ProgramData\ssh\sshd_config') + "`n    PermitTTY no`n"))
    $r = Invoke-Script $m @{ Undo = $true; Yes = $true }
    Check ($r.Code -eq 0 -and (Get-Text 'C:\ProgramData\ssh\sshd_config') -ceq "$Custom`n    PermitTTY no`n" -and $r.Text -match 'changes in .*sshd_config that somebody made after') '-Undo keeps what somebody added to the settings'
    $m = Set-Server (New-Machine) $Custom 'Auto' $true; [void](Invoke-Script $m $Fine); $global:M = $m
    Set-Played 'C:\ProgramData\ssh\sshd_config' ([Text.Encoding]::Latin1.GetBytes((Get-Text 'C:\ProgramData\ssh\sshd_config').Replace('# END PROVASET', '#')))
    $r = Invoke-Script $m @{ Undo = $true; Yes = $true }
    Check ($r.Code -eq 2 -and $r.Text -match 'were changed. Take the lines') '-Undo does not guess where a damaged block ends'
    $m = New-Machine; $before = Get-Picture $m; [void](Invoke-Script $m $Fine); $global:M = $m; $m.users.Remove('provaset'); Set-Played 'C:\ProgramData\Provaset\mine.txt' ([byte[]]@(65)); $m.profile_in_use = $true; $m.profiles = @('S-1-5-21-1111111111-2222222222-3333333333-1005')
    $r = Invoke-Script $m @{ Undo = $true; Yes = $true }
    Check ($r.Code -eq 0 -and $r.Text -match 'ProgramData\\Provaset, because it holds something' -and $r.Text -match 'below C:\\Users' -and $m.files.Count -eq 1 -and $m.rights.SeDenyInteractiveLogonRight.Count -eq 2) '-Undo without the account, with a foreign file and a profile in use: the rest goes, and what stays is said'
    $m = Set-Server (New-Machine) $Custom 'Auto' $true; $before = Get-Picture $m; [void](Invoke-Script $m $Fine); $global:M = $m; foreach ($n in 'before.json', 'sshd_config.before') { $m.files.Remove("C:\Program Files\Provaset\$n"); $m.acl.Remove("C:\Program Files\Provaset\$n") }
    $r = Invoke-Script $m $Fine
    Check ($r.Code -eq 2 -and $r.Text -match 'its notes are gone' -and $r.Changes -eq 0) 'without its notes the script does not set up again'
    $r = Invoke-Script $m @{ Undo = $true; Yes = $true }
    Check ($r.Code -eq 0 -and $r.Text -match 'notes about how it was are gone' -and (Get-Picture $m) -ceq $before) '-Undo without the notes takes back what has our name'
}

# 5. What a set-up leaves, as files: for the test with a real SSH server and the real programs (test_target.py).
if ($Only -eq 'export') {
    $m = New-Machine
    $r = Invoke-Script $m @{ Key = $env:PVT_KEY; From = $env:PVT_FROM; Yes = $true }
    Check ($r.Code -eq 0) 'set up for the test with a real SSH server'
    foreach ($p in 'C:\ProgramData\ssh\sshd_config', 'C:\ProgramData\ssh\provaset_authorized_keys', 'C:\Program Files\Provaset\Send-ProvasetFacts.ps1', 'C:\Program Files\Provaset\Save-ProvasetFacts.ps1') { [IO.File]::WriteAllBytes("$Out/$($p.Substring($p.LastIndexOf('\') + 1))", (Get-PvtBytes $p)) }
}
"$script:bad failed"
exit [int]($script:bad -gt 0)
