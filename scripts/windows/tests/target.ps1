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
$played = "$Out/Prepare.ps1"
[IO.File]::WriteAllText($played, $source.Replace("$mark", ". $here/target_fakes.ps1`n$mark"))
[void](New-Item -ItemType Directory -Force /var/empty)
if (-not (Test-Path /etc/ssh/ssh_host_ed25519_key)) { & ssh-keygen -A | Out-Null }
& ssh-keygen -q -t ed25519 -N '' -f /tmp/other_key | Out-Null

$Key = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIhC6lxbZ3PgW4lQBQhu9hJ5rVPnRr4y3qB1D5m0Zk7X provaset'
$From = '192.0.2.10'
$Script = 'C:\Program Files\ProvasetSetup\Prepare-ProvasetTarget.ps1'
$Fine = @{ Key = $Key; From = $From; Yes = $true }

function New-Machine {
    # A Windows 11 without an SSH server
    return @{
        admin = $true; shell = @('FullLanguage', $false, 5, $false); me = 'erika.mustermann'; myself = $Script; local = @('192.0.2.50', 'fe80::5', '127.0.0.1', '::1'); wall = 'on'; links = @(); maker = 'S-1-5-32-544'; newer = ''; policy = 'Undefined'; build = '26300'; product = 1
        service = $null; capability = 'NotPresent'; source = 'ok'; hates_block = $false; late = 0; asking = 'ok'; active = ''; other_server = $false; registry = @{}
        # C:\ and C:\ProgramData let everybody make folders, and C:\ gives everybody the right to change what is made there:
        # www.stigviewer.com, V-253274
        files = @{ $Script = '' }
        acl = @{ 'C:' = (New-Acl $true ($Admins + , @('Allow', 'S-1-5-11', 1245631)) 'S-1-5-18'); 'C:\Program Files' = (New-Acl $true ($Admins + , @('Allow', 'S-1-5-32-545', 1179817)) 'S-1-5-18')
            'C:\ProgramData' = (New-Acl $true ($Admins + , @('Allow', 'S-1-5-32-545', 1179823)) 'S-1-5-18'); 'C:\Program Files\ProvasetSetup' = (New-Acl $false); $Script = (New-Acl $false) }
        folders = @{ 'C:' = $true; 'C:\Program Files' = $true; 'C:\ProgramData' = $true; 'C:\Program Files\ProvasetSetup' = $true }
        users = @{ 'erika.mustermann' = @{ sid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'; about = ''; enabled = $true } }; profiles = @(); profile_in_use = $false
        # The names are those of a German Windows
        groups = @{ Administratoren = @{ sid = 'S-1-5-32-544'; members = @('S-1-5-21-1111111111-2222222222-3333333333-1001') }; Benutzer = @{ sid = 'S-1-5-32-545'; members = @('S-1-5-11') } }
        rules = @{}; tasks = @{}; taskfolder = $false; reading = 'ok'; secedit = 'ok'; changes = 0
        rights = @{ SeDenyInteractiveLogonRight = @('Gast', '*S-1-5-32-546'); SeDenyRemoteInteractiveLogonRight = @(); SeNetworkLogonRight = @('*S-1-1-0', '*S-1-5-32-544') }
    }
}
function Set-Server {
    # The same with an SSH server that is there
    param($Machine, [string]$Config, [string]$Start, [bool]$Runs, [switch]$Default)
    $global:M = $Machine
    $Machine.capability = 'Installed'
    $Machine.service = @{ path = 'C:\Windows\System32\OpenSSH\sshd.exe'; start = 'Manual'; state = 'Stopped' }
    $Machine.rules['OpenSSH-Server-In-TCP'] = @{ enabled = 'True'; port = 22; from = @('Any') }
    $ssh = 'C:\ProgramData\ssh'
    Set-Played 'C:\Windows\System32\OpenSSH\sshd_config_default' ([Text.Encoding]::ASCII.GetBytes($(if ($Config -and $Default) { $Config } else { $DefaultConfig })))
    if ($Config) { $Machine.folders[$ssh] = $true; $Machine.acl[$ssh] = New-Acl $true ($Admins + , @('Allow', 'S-1-5-11', 1179817)); Set-Played "$ssh\sshd_config" ([Text.Encoding]::Latin1.GetBytes($Config)); Start-Played }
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
$Mallory = 'S-1-5-21-1111111111-2222222222-3333333333-1077' # an ordinary user of the machine
function Move-Script { param($Machine, [string]$Folder) $Machine.folders[$Folder] = $true; $Machine.acl[$Folder] = New-Acl $false; $Machine.myself = "$Folder\Prepare-ProvasetTarget.ps1"; $Machine.files[$Machine.myself] = ''; $Machine.acl[$Machine.myself] = New-Acl $false; return $Machine }
function Test-Safe {
    # Whether nobody but administrators may change a file or anything in a folder
    param($Machine, [string]$Path)
    $global:M = $Machine
    foreach ($p in @($Machine.acl.Keys | Where-Object { $_ -eq $Path -or $_.StartsWith("$Path\") })) { if ($Machine.acl[$p].owner -ne 'S-1-5-32-544' -or @(Get-Rights $p | Where-Object { $_[1] -notin 'S-1-5-18', 'S-1-5-32-544' -and ($_[2] -band 0xD0156) }).Count) { return $false } }
    return $Machine.acl.ContainsKey($Path)
}
function Split-PvtText { param([string]$Text) return $Text -replace '(?s)# BEGIN PROVASET.*# END PROVASET\r?\n', '' }
function Copy-Machine { param($Machine) return ConvertFrom-Json -AsHashtable (ConvertTo-Json -Depth 9 $Machine) }
function Invoke-Script {
    param($Machine, [hashtable]$Words, [int]$FailAt = 0, $Answer = $null)
    $global:M = $Machine; $global:M.changes = 0; $global:FailAt = $FailAt; $global:Answer = $Answer; $global:Log = New-Object System.Collections.ArrayList; $global:Waited = 0; $global:Password = ''
    $text = (& $played @Words 6>&1 2>&1 | Out-String)
    $r = @{ Code = $LASTEXITCODE; Text = $text; Changes = $global:M.changes }
    if ($global:Password) { $script:Passwords += $global:Password }
    foreach ($word in @('PVS-HOST') + $script:Passwords) { if ($text.Contains($word) -or (Get-Picture $global:M).Contains($word)) { "FAIL a secret or a name comes out: $($word.Substring(0, 4))..."; $script:bad++ } }
    return $r
}
$script:Passwords = @()
function Invoke-Undo {
    # -Undo, and once more when it says so: when Windows may still be installing its SSH server, it is started again later.
    param($Machine, [switch]$Coming)
    $r = Invoke-Script $Machine @{ Undo = $true; Yes = $true }
    if ($r.Code -eq 0 -and $r.Text -match 'In 20 minutes start this script with -Undo once more') {
        $script:Again++
        $file = 'C:\Program Files\Provaset\before.json'
        if ($Coming) { $Machine.capability = 'Installed'; $Machine.service = @{ path = 'C:\Windows\System32\OpenSSH\sshd.exe'; start = 'Manual'; state = 'Stopped' }; $Machine.rules['OpenSSH-Server-In-TCP'] = @{ enabled = 'True'; port = 22; from = @('Any') }; $global:M = $Machine; Set-Played 'C:\Windows\System32\OpenSSH\sshd_config_default' ([Text.Encoding]::ASCII.GetBytes($DefaultConfig)) }
        else { $global:M = $Machine; Set-Played $file ([Text.Encoding]::ASCII.GetBytes(((Get-Text $file) -replace '("installing": *")[0-9]{12}"', '${1}202601010000"'))) }
        $r = Invoke-Script $Machine @{ Undo = $true; Yes = $true }
    }
    return $r
}
$script:Again = 0
function Get-Text { param([string]$Path) $b = Get-PvtBytes $Path; if ($null -eq $b) { return '' }; return [Text.Encoding]::Latin1.GetString($b) }
function Get-Effective {
    # What the real sshd makes of the settings for somebody
    param([string]$User, [string]$From = '192.0.2.10')
    return @((Invoke-Real -Words '-T', '-f', 'C:\ProgramData\ssh\sshd_config', '-C', "user=$User,host=x,addr=$From,laddr=192.0.2.1,lport=22" -Path 'C:\ProgramData\ssh\sshd_config').Lines)
}

$Custom = "Port 2222`nPasswordAuthentication no`n# K$([char]0xFC)che`nAuthorizedKeysFile .ssh/authorized_keys`nSubsystem sftp sftp-server.exe`n  match user backup`n    PasswordAuthentication yes`n    PermitTTY no`nMatch Group administrators`n    AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys"
$Server2025 = $NewerConfig
$Makers = [ordered]@{
    'a new Windows 11'                 = { New-Machine }
    'a server that others use'         = { Set-Server (New-Machine) $Custom 'Auto' $true }
    'Windows Server 2025, switched off' = { $m = New-Machine; $m.product = 3; $m.build = '26100'; $m.groups['OpenSSH Users'] = @{ sid = 'S-1-5-32-585'; members = @() }; $m = Set-Server $m $Server2025 'Disabled' $false -Default; $m }
    'a server that never ran'          = { Set-Server (New-Machine) '' 'Manual' $false }
    'a server without a Match'         = { Set-Server (New-Machine) "PasswordAuthentication no`r`n" 'Auto' $true }
}
function Set-Facts { param([double]$Hours) Set-Played 'C:\ProgramData\Provaset\facts.json' ([Text.Encoding]::ASCII.GetBytes("{ `"collected_at`": `"$([datetime]::UtcNow.AddHours(-$Hours).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"))`" }")) }
function Start-Again { param([string]$Text) $m = ConvertFrom-Json -AsHashtable $Text; $global:M = $m; $m.changes = 0; $global:FailAt = 0; if ($m.service) { $m.service.state = 'Stopped'; $m.active = ''; if ($m.service.start -eq 'Auto') { Start-Played } }; return $m }
function Get-Shots { param($Machine, [hashtable]$Words) $global:Shots = New-Object System.Collections.ArrayList; [void](Invoke-Script $Machine $Words); $taken = $global:Shots; $global:Shots = $null; return , $taken }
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
        Check ("$(@(Get-Rights 'C:\ProgramData\ssh\provaset_authorized_keys' | ForEach-Object { $_[1] } | Sort-Object -Unique))" -eq 'S-1-5-18 S-1-5-32-544') "$name`: nobody else may even read the list of keys, or the SSH server refuses the key"
        $us = Get-Effective 'provaset'
        $program = 'forcecommand C:\Windows\system32\WindowsPowerShell\v1.0\powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "C:\Program Files\Provaset\Send-ProvasetFacts.ps1"'
        foreach ($line in $program, 'permittty no', 'disableforwarding yes', 'allowtcpforwarding no', 'authenticationmethods publickey', 'passwordauthentication no', 'acceptenv PROVASET_NONE', 'trustedusercakeys none', 'authorizedkeyscommand none', 'maxsessions 1', 'clientaliveinterval 30', 'clientalivecountmax 4', 'authorizedkeysfile __PROGRAMDATA__/ssh/provaset_authorized_keys') { Check ($us -contains $line) "$name`: for the account counts $($line.Substring(0, [Math]::Min(60, $line.Length)))" }
        if ($used) { foreach ($u in $others) { Check ("$(Get-Effective $u)" -ceq $was[$u]) "$name`: nothing changes for $u" } }
        else { Check ((Get-Effective 'erika.mustermann') -contains 'allowusers provaset') "$name`: nobody else gets in" }
        Check ($m.rules['Provaset-SSH-In'].enabled -eq 'True' -and "$($m.rules['Provaset-SSH-In'].from)" -eq '192.0.2.10' -and $m.rules['Provaset-SSH-In'].port -eq $(if ($name -match 'others use') { 2222 } else { 22 })) "$name`: the port is open for the scanner"
        Check ($m.rules['OpenSSH-Server-In-TCP'].enabled -eq $(if ($used) { 'True' } else { 'False' })) "$name`: the rule for everybody is $(if ($used) { 'left alone' } else { 'switched off' })"
        $sid = $m.users.provaset.sid
        Check (@($m.groups.Values | Where-Object { $_.members -contains $sid } | ForEach-Object { $_.sid }) -join ' ' -eq $(if ($name -match '2025') { 'S-1-5-32-585' } else { '' })) "$name`: the account is in no group but the one for SSH"
        Check ($m.rights.SeDenyInteractiveLogonRight -contains "*$sid" -and $m.rights.SeDenyInteractiveLogonRight -contains 'Gast' -and $m.rights.SeDenyRemoteInteractiveLogonRight -contains "*$sid" -and $m.rights.SeNetworkLogonRight.Count -eq 2) "$name`: it may not sign in at the screen, and the other rights stay"
        Check ((Get-Text 'C:\ProgramData\ssh\provaset_authorized_keys') -ceq "restrict,from=`"192.0.2.10`" $($Key.Replace(' provaset', '')) provaset-scanner`n") "$name`: one key, from one address"
        foreach ($p in 'C:\ProgramData\ssh\provaset_authorized_keys', 'C:\Program Files\Provaset', 'C:\Program Files\Provaset\Send-ProvasetFacts.ps1', 'C:\ProgramData\Provaset', 'C:\ProgramData\Provaset\facts.json') {
            $global:M = $m
            $write = @(Get-Rights $p | Where-Object { $_[1] -notin 'S-1-5-18', 'S-1-5-32-544' -and ($_[2] -band 0xD0156) })
            $see = @(Get-Rights $p | Where-Object { $_[1] -notin 'S-1-5-18', 'S-1-5-32-544' } | ForEach-Object { $_[1] })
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
            if ($r.Code -ne 2 -and $what -notmatch 'user rights|rights\.|sshd_config\.new|needs a password') { $wrong++; "     change $n ($what) failed and the script says $($r.Code)" }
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
            if ($r.Code -eq 0 -and $r.Text -match 'The notes could not be changed' -and (Get-Picture $m) -ceq $before) { continue }
            if ($r.Code -eq 0) { if ($r.Text -notmatch 'the empty folder "Provaset" in the Task Scheduler|the number of the account in the lists') { $wrong++; "     -Undo could not $what and does not say that it stays" }; continue }
            $r = Invoke-Script $m @{ Undo = $true; Yes = $true }
            if ($r.Code -ne 0 -or (Get-Picture $m) -cne $before) { $wrong++; "     -Undo failed at $n ($what), and a second one leaves something: $($r.Code)"; $r.Text; if ($wrong -eq 1) { $before; Get-Picture $m } }
        }
        Check ($wrong -eq 0) "$name`: -Undo failed at each of its $all changes once, and a second one finished it"
    }
}

# 3. What is refused, with a sentence, and nothing is changed.
if (Test-Part 'refusals') {
    $server = { param([string]$More, [string]$Behind) Set-Server (New-Machine) ("$More`r`n$Server2025$Behind".Replace("AllowGroups administrators `"openssh users`"`r`n", '')) 'Auto' $true }
    foreach ($try in @(
            @('no administrator', { $m = New-Machine; $m.admin = $false; $m }, @{}, 'no administrator rights'),
            @('PowerShell 7', { $m = New-Machine; $m.shell = @('FullLanguage', $false, 7, $false); $m }, @{}, 'This is PowerShell 7'),
            @('32 bit', { $m = New-Machine; $m.shell = @('FullLanguage', $true, 5, $false); $m }, @{}, '32 bit PowerShell'),
            @('Smart App Control', { $m = New-Machine; $m.shell = @('ConstrainedLanguage', $false, 5, $false); $m }, @{}, 'Switch nothing off'),
            @('signed scripts only', { $m = New-Machine; $m.policy = 'AllSigned'; $m }, @{}, 'only signed scripts'),
            @('a domain controller', { $m = New-Machine; $m.product = 2; $m }, @{}, 'domain controller'),
            @('an old Windows', { $m = New-Machine; $m.build = '14393'; $m }, @{}, 'This one is older'),
            @('the name is taken', { $m = New-Machine; $m.users['Provaset'] = @{ sid = 'S-1-5-21-1-2-3-1009'; about = 'my own'; enabled = $true }; $m }, @{}, "There is an account 'provaset' already"),
            @('a folder of somebody', { $m = New-Machine; $m.folders['C:\ProgramData\Provaset'] = $true; $m.acl['C:\ProgramData\Provaset'] = New-Acl $true $Admins; $m.files['C:\ProgramData\Provaset\x'] = ''; $m }, @{}, 'There is a folder C:\\ProgramData\\Provaset already'),
            @('a folder that everybody can change', { $m = New-Machine; $m.folders['C:\ProgramData\Provaset'] = $true; $m.acl['C:\ProgramData\Provaset'] = New-Acl $true $Admins 'S-1-5-21-1-2-3-1009'; $m }, @{}, 'There is a folder C:\\ProgramData\\Provaset already'),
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
            @('a folder of the server that everybody can change', { $m = New-Machine; $m.folders['C:\ProgramData\ssh'] = $true; $m.acl['C:\ProgramData\ssh'] = New-Acl $false; $m }, @{}, 'may change C:\\ProgramData\\ssh\. There the SSH server keeps its settings'),
            @('settings of the server that a person owns', { $m = & $server ''; $m.acl['C:\ProgramData\ssh\sshd_config'] = New-Acl $true $Admins $Mallory; $m }, @{}, 'may change C:\\ProgramData\\ssh\\sshd_config'),
            @('a host key that somebody put there before the first start', { $m = New-Machine; $m.folders['C:\ProgramData\ssh'] = $true; $m.acl['C:\ProgramData\ssh'] = New-Acl $true $Admins; $global:M = $m; Set-Played 'C:\ProgramData\ssh\ssh_host_ed25519_key' ([byte[]]@(1)); $m.acl['C:\ProgramData\ssh\ssh_host_ed25519_key'].owner = $Mallory; $m }, @{}, 'may change C:\\ProgramData\\ssh\\ssh_host_ed25519_key'),
            @('the folder of the server is a link', { $m = & $server ''; $m.links = @('C:\ProgramData\ssh'); $m }, @{}, 'ProgramData\\ssh is a link'),
            @('a folder of ours is a link', { $m = New-Machine; $m.folders['C:\ProgramData\Provaset'] = $true; $m.acl['C:\ProgramData\Provaset'] = New-Acl $true $Admins; $m.links = @('C:\ProgramData\Provaset'); $m }, @{}, 'ProgramData\\Provaset is a link'),
            @('the script lies below C:\', { Move-Script (New-Machine) 'C:\ProvasetSetup' }, @{}, 'does not lie where only administrators can change it: C:\\ProvasetSetup\\Prepare-ProvasetTarget\.ps1[\s\S]*Copy-Item'),
            @('the folder is safe, and somebody can take away the one above it', { $m = New-Machine; $m.folders['C:\Tools'] = $true; $m.acl['C:\Tools'] = New-Acl $false; $m = Move-Script $m 'C:\Tools\ProvasetSetup'; $m.acl['C:\Tools\ProvasetSetup'] = New-Acl $true $Admins; $m }, @{}, 'does not lie where only administrators can change it: C:\\Tools'),
            @('the script was moved and still belongs to a person', { $m = New-Machine; $m.acl[$Script].owner = 'S-1-5-21-1111111111-2222222222-3333333333-1001'; $m }, @{}, 'Copy, and do not move it'),
            @('nobody knows where the script lies', { $m = New-Machine; $m.myself = ''; $m }, @{}, 'does not lie where only administrators'),
            @('a window over SSH', { $m = New-Machine; $m.shell = @('FullLanguage', $false, 5, $true); $m }, @{}, 'came in over SSH'),
            @('a server that somebody starts by hand', { Set-Server (New-Machine) $Custom 'Manual' $false }, @{}, 'somebody has set it up: the settings are not those that Windows brings'),
            @('a server that is switched off and names people', { Set-Server (New-Machine) "AllowUsers bob`r`n" 'Disabled' $false }, @{}, 'somebody has set it up'),
            @('a server that is switched off and has keys', { $m = Set-Server (New-Machine) $DefaultConfig 'Manual' $false; Set-Played 'C:\ProgramData\ssh\administrators_authorized_keys' ([byte[]]@(65)); $m }, @{}, 'there is a list of keys of administrators'),
            @('AcceptEnv for the network of the scanner', { & $server '' "Match Address 192.0.2.0/24`r`n    AcceptEnv *`r`n" }, @{}, 'AcceptEnv is set.*\(Asked for a login from 192\.0\.2\.10\.\)'),
            @('a jail for the network of the scanner', { & $server '' "Match Address 192.0.2.0/24`r`n    ChrootDirectory C:/jail`r`n" }, @{}, 'ChrootDirectory is set'),
            @('DenyUsers for the network of the scanner', { & $server '' "Match Address 192.0.2.0/24`r`n    DenyUsers *`r`n" }, @{}, 'DenyUsers keeps'),
            @('AllowGroups for the network of the scanner', { & $server '' "Match Address 192.0.2.0/24`r`n    AllowGroups admins`r`n" }, @{}, 'AllowGroups lets only certain groups in'),
            @('a rule for the end of the network', { & $server '' "Match Address 192.0.2.254`r`n    AcceptEnv *`r`n" }, @{ From = '192.0.2.0/24' }, 'AcceptEnv is set.*from 192\.0\.2\.254'),
            @('a rule for the second address', { & $server '' "Match Address 2001:db8::7`r`n    AcceptEnv *`r`n" }, @{ From = '192.0.2.10,2001:db8::7' }, 'AcceptEnv is set.*from 2001:db8::7'),
            @('a rule for the address of this machine', { & $server '' "Match LocalAddress 192.0.2.50`r`n    AcceptEnv *`r`n" }, @{}, 'AcceptEnv is set'),
            @('a rule for the port', { & $server 'Port 2222' "Match LocalPort 2222`r`n    AcceptEnv *`r`n" }, @{}, 'AcceptEnv is set'),
            @('a rule for the second port', { & $server "Port 22`r`nPort 2222" "Match LocalPort 2222`r`n    AcceptEnv *`r`n" }, @{}, 'AcceptEnv is set'),
            @('the placeholder of the console', { New-Machine }, @{ From = 'ADDRESS-OF-THE-SCANNER' }, 'still says ADDRESS-OF-THE-SCANNER'),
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
        [void](Invoke-Undo $m); $m.source = 'ok'
        Check ((Get-Picture $m) -ceq $before) "Windows does not install the server ($($try[0])): -Undo"
    }
    # The window is closed while Windows installs the server, and Windows goes on by itself.
    foreach ($coming in $true, $false) {
        $m = New-Machine; $before = Get-Picture $m
        $moments = Get-Shots $m $Fine; $shot = @($moments | Where-Object { $_[0] -eq 'install the server' })[0]
        $m = Start-Again $shot[1]; $script:Again = 0
        $r = Invoke-Undo $m -Coming:$coming
        Check ($script:Again -eq 1 -and $r.Code -eq 0 -and (Get-Picture $m) -ceq $before) "the script is ended while Windows installs the server, and it $(if ($coming) { 'comes later' } else { 'never comes' }): a second -Undo brings the machine from before back"
        $m = Start-Again $shot[1]; $r = Invoke-Script $m $Fine; Check ($r.Code -eq 0) 'the same, and a new set-up instead: it goes on'
        $r = Invoke-Script $m @{ Undo = $true; Yes = $true }; Check ((Get-Picture $m) -ceq $before) 'the same machine: -Undo'
    }
    $m = Set-Server (New-Machine) $Custom 'Auto' $true; $m.hates_block = $true; $config = $m.files['C:\ProgramData\ssh\sshd_config']
    $r = Invoke-Script $m $Fine
    Check ($r.Code -eq 2 -and $r.Text -match 'Its old settings are back' -and $m.service.state -eq 'Running' -and $m.active -ceq $config) 'the server does not start with the block: the old settings are back and it runs'

    # The server of Windows says that it runs before it reads its settings, and ends a moment later.
    $m = Set-Server (New-Machine) $Custom 'Auto' $true; $m.hates_block = 'late'
    $r = Invoke-Script $m $Fine
    Check ($r.Code -eq 2 -and $r.Text -match 'Its old settings are back' -and $m.service.state -eq 'Running' -and $m.active -ceq $config) 'the server starts with the block and ends again: the old settings are back and it runs'

    # A rule of the machine takes the login over the network from local accounts, or nothing may run as a task.
    foreach ($try in @('no login over the network', "does not let the account 'provaset' sign in over the network"), @('never runs', 'the task that asks it did not run')) {
        $m = Set-Server (New-Machine) $Custom 'Auto' $true; $before = Get-Picture $m; $m.asking = $try[0]
        $r = Invoke-Script $m $Fine
        Check ($r.Code -eq 2 -and $r.Text -match $try[1] -and (Get-Text 'C:\ProgramData\ssh\sshd_config') -ceq $Custom -and $m.tasks.Count -eq 0) "the SSH server is asked as SYSTEM: $($try[0])"
        [void](Invoke-Script $m @{ Undo = $true; Yes = $true }); $m.asking = 'ok'
        Check ((Get-Picture $m) -ceq $before) "the same machine: -Undo"
    }
    # A second rule for a group of the scan account, which only the login itself can tell
    $m = New-Machine; [void](Invoke-Script $m $Fine); $r = Invoke-Script $m @{ Check = $true }; $was = Get-Picture $m
    Check ($r.Code -eq 0 -and $r.Text -notmatch 'unable to resolve') '-Check asks as SYSTEM, because nobody else may ask for another account'

    $m = New-Machine; $m.reading = 'fails'
    $r = Invoke-Script $m $Fine
    Check ($r.Code -eq 2 -and $r.Text -match 'BAD .*There are no facts: the reading failed with the word ManagementException') 'the task cannot read the facts: that is said'
    # What stops the script by surprise is told with its place, and the folder of the script is not.
    $m = New-Machine; $r = Invoke-Script $m $Fine -FailAt 9
    Check ($r.Code -eq 2 -and $r.Text -match '(?m)^Where: [\w-]+ \d+, .*Install-Pvt \d+, <ScriptBlock> \d+' -and $r.Text -notmatch 'Where: .*(/|\\)') 'an error that nobody expected names its place in the script'
    $m = New-Machine; $m.reading = 'hangs'
    $r = Invoke-Script $m $Fine
    Check ($r.Code -eq 2 -and $r.Text -match 'still runs' -and $global:Waited -ge 300 -and $global:Waited -lt 330) 'the task takes long: five minutes, and then a sentence'
    # The right line of the sentence repairs the folder, and then the set-up goes through.
    $m = New-Machine; $m.folders['C:\ProgramData\ssh'] = $true; $m.acl['C:\ProgramData\ssh'] = New-Acl $true $Admins; $before = Get-Picture $m
    $r = Invoke-Script $m $Fine
    Check ($r.Code -eq 0) 'a folder of the server that is there and empty is fine'
    $r = Invoke-Script $m @{ Undo = $true; Yes = $true }
    Check ($r.Code -eq 0 -and (Get-Picture $m) -ceq $before) 'the folder that was there stays, and what the server made in it goes'
    foreach ($when in 'when it comes', 'when it starts') {
        $m = New-Machine; $m.newer = $when; $before = Get-Picture $m
        $r = Invoke-Script $m $Fine
        Check ($r.Code -eq 0 -and $r.Text -notmatch 'BAD' -and "$($m.groups['OpenSSH Users'].members)" -eq $m.users.provaset.sid) "Windows brings the group for SSH $when`: the scan account gets into it"
        $r = Invoke-Script $m @{ Undo = $true; Yes = $true }; $left = "$($m.groups['OpenSSH Users'].members)"; $m.groups.Remove('OpenSSH Users')
        Check ($r.Code -eq 0 -and $left -eq '' -and $r.Text -match 'the group "OpenSSH Users", if Windows brought it' -and (Get-Picture $m) -ceq $before) "Windows brings the group for SSH $when`: -Undo"
    }
    $m = New-Machine; $m.maker = 'S-1-5-21-1111111111-2222222222-3333333333-1001'; $before = Get-Picture $m
    $r = Invoke-Script $m $Fine
    Check ($r.Code -eq 0 -and (Test-Safe $m 'C:\Program Files\Provaset') -and (Test-Safe $m 'C:\ProgramData\ssh')) 'new files belong to the person who makes them: the script gives them to the administrators'
    $r = Invoke-Script $m @{ Undo = $true; Yes = $true }
    Check ($r.Code -eq 0 -and (Get-Picture $m) -ceq $before) 'the same machine: -Undo'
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
            @('AcceptEnv for the scanner came later', { param($m) Set-Played 'C:\ProgramData\ssh\sshd_config' ([Text.Encoding]::ASCII.GetBytes((Get-Text 'C:\ProgramData\ssh\sshd_config') + "Match Address 192.0.2.10`n AcceptEnv COR_*`n")) }, 'AcceptEnv is set'),
            @('an authority for keys comes first', { param($m) Set-Played 'C:\ProgramData\ssh\sshd_config' ([Text.Encoding]::ASCII.GetBytes((Get-Text 'C:\ProgramData\ssh\sshd_config').Replace('# BEGIN PROVASET', "Match Address 192.0.2.10`n TrustedUserCAKeys /x`n# BEGIN PROVASET"))) }, 'trustedusercakeys is set'),
            @('a program for keys comes first', { param($m) Set-Played 'C:\ProgramData\ssh\sshd_config' ([Text.Encoding]::ASCII.GetBytes((Get-Text 'C:\ProgramData\ssh\sshd_config').Replace('# BEGIN PROVASET', "Match Address 192.0.2.10`n AuthorizedKeysCommand /x`n# BEGIN PROVASET"))) }, 'authorizedkeyscommand is set'),
            @('a second list of keys comes first', { param($m) Set-Played 'C:\ProgramData\ssh\sshd_config' ([Text.Encoding]::ASCII.GetBytes((Get-Text 'C:\ProgramData\ssh\sshd_config').Replace('# BEGIN PROVASET', "Match Address 192.0.2.10`n AuthorizedKeysFile .ssh/k __PROGRAMDATA__/ssh/provaset_authorized_keys`n# BEGIN PROVASET"))) }, 'does not use its own list of keys alone'),
            @('the facts have rules of their own', { param($m) $m.acl['C:\ProgramData\Provaset\facts.json'].rules = @(, @('Allow', $Mallory, 2032127)) }, 'Not only administrators may change the file with the facts: .*facts.json'),
            @('the facts belong to a person', { param($m) $m.acl['C:\ProgramData\Provaset\facts.json'].owner = $Mallory }, 'Not only administrators may change the file with the facts'),
            @('one program has rules of its own', { param($m) $m.acl['C:\Program Files\Provaset\Save-ProvasetFacts.ps1'].rules = @(, @('Allow', 'S-1-5-32-545', 2)) }, 'Not only administrators may change the programs: .*Save-ProvasetFacts.ps1'),
            @('the settings have rules of their own', { param($m) $m.acl['C:\ProgramData\ssh\sshd_config'].rules = @(, @('Allow', 'S-1-5-11', 2)) }, 'Not only administrators may change the settings of the SSH server'),
            @('others may read the list of keys', { param($m) $m.acl['C:\ProgramData\ssh\provaset_authorized_keys'].rules += , @('Allow', 'S-1-5-11', 1179817) }, 'Not only administrators may change the list of keys: others may read .*the SSH server can refuse the key'),
            @('the last reading failed', { param($m) Set-Played 'C:\ProgramData\Provaset\facts.error' ([Text.Encoding]::ASCII.GetBytes('OutOfMemoryException')) }, 'since then this machine could not be read again: .*OutOfMemoryException'),
            @('facts from ten hours ago on a server', { param($m) $m.product = 3; Set-Facts 10 }, 'which is too old'),
            @('damaged notes', { param($m) Set-Played 'C:\Program Files\Provaset\before.json' ([byte[]]::new(300)) }, 'The notes .* cannot be used: they are damaged'),
            @('a second key', { param($m) Set-Played 'C:\ProgramData\ssh\provaset_authorized_keys' ([Text.Encoding]::ASCII.GetBytes((Get-Text 'C:\ProgramData\ssh\provaset_authorized_keys') * 2)) }, 'list of keys of the account is missing or was changed'),
            @('others may write the facts', { param($m) $m.acl['C:\ProgramData\Provaset'].rules += , @('Allow', 'S-1-5-32-545', 2) }, 'Not only administrators may change the file with the facts'),
            @('the folder of the programs has another owner', { param($m) $m.acl['C:\Program Files\Provaset'].owner = 'S-1-5-21-1-2-3-1001' }, 'Not only administrators may change the programs'),
            @('a program was changed', { param($m) Set-Played 'C:\Program Files\Provaset\Save-ProvasetFacts.ps1' ([byte[]]@(65)) }, 'from another version: Save-ProvasetFacts.ps1'),
            @('the rule is off', { param($m) $m.rules['Provaset-SSH-In'].enabled = 'False' }, 'rule of the firewall'),
            @('the task is gone', { param($m) $m.tasks.Remove('\Provaset\Facts') }, 'The task is missing'),
            @('old facts', { param($m) Set-Played 'C:\ProgramData\Provaset\facts.json' ([Text.Encoding]::ASCII.GetBytes('{ "collected_at": "2026-01-01T00:00:00Z" }')); $m.tasks['\Provaset\Facts'].last = 5 }, 'too old: the task ended with the number 5'))) {
        $m = New-Machine; [void](Invoke-Script $m $Fine); $global:M = $m; & $try[1] $m; $was = Get-Picture $m
        $r = Invoke-Script $m @{ Check = $true }
        Check ($r.Code -eq 3 -and $r.Text -match "BAD .*$($try[2])" -and (Get-Picture $m) -ceq $was) "-Check finds: $($try[0])"
    }

    # What -Check says and does not call wrong
    foreach ($try in @(
            @('AcceptEnv for everybody: the block has a list of its own', { param($m) Set-Played 'C:\ProgramData\ssh\sshd_config' ([Text.Encoding]::ASCII.GetBytes("AcceptEnv LANG`n" + (Get-Text 'C:\ProgramData\ssh\sshd_config'))) }, 'asked for logins from 192\.0\.2\.10\)'),
            @('an authority for the keys of everybody', { param($m) Set-Played 'C:\ProgramData\ssh\sshd_config' ([Text.Encoding]::ASCII.GetBytes("TrustedUserCAKeys /x`n" + (Get-Text 'C:\ProgramData\ssh\sshd_config'))) }, 'One key may log in'),
            @('the firewall is off', { param($m) $m.wall = 'off Private' }, '  \?    The firewall is OFF for networks of the kind: Private'),
            @('the firewall lets nobody in', { param($m) $m.wall = 'shut Public' }, '  \?    The firewall lets nobody in.*Public'),
            @('a policy ignores the rules of the machine', { param($m) $m.wall = 'deaf Domain' }, '  \?    A policy ignores the rules'),
            @('the firewall does not answer', { param($m) $m.wall = 'silent' }, '  \?    Nobody knows whether the firewall is on'),
            @('another rule opens the port', { param($m) $m.rules['Old'] = @{ enabled = 'True'; port = @('80', '20-25'); from = @('Any') } }, '  \?    Another rule of the firewall opens port 22 too, .*: the rule Old\.'),
            @('somebody has opened the server', { param($m) $m.rules['OpenSSH-Server-In-TCP'].enabled = 'True' }, "  \?    Somebody has changed the SSH server since the set-up: the rule 'OpenSSH-Server-In-TCP'"),
            @('SYSTEM has another name in French', { param($m) $m.tasks['\Provaset\Facts'].shown = "Syst$([char]0xE8)me" }, 'runs as SYSTEM'),
            @('facts from ten hours ago on Windows 11', { param($m) Set-Facts 10 }, '  \?    The facts are from .*More than one reading is missing'),
            @('facts from eight hours ago on a server', { param($m) $m.product = 3; Set-Facts 8 }, '  ok   The facts are from'))) {
        $m = New-Machine; [void](Invoke-Script $m $Fine); $global:M = $m; & $try[1] $m
        $r = Invoke-Script $m @{ Check = $true }
        Check ($r.Code -eq 0 -and $r.Text -match $try[2] -and $r.Text -notmatch 'BAD') "-Check is content and says: $($try[0])"
    }
    # Rules that open nothing for others are not named
    $m = New-Machine; $m.rules['Off'] = @{ enabled = 'False'; port = 22; from = @('Any') }; $m.rules['Shut'] = @{ enabled = 'True'; port = 22; from = @('Any'); block = $true }; $m.rules['Out'] = @{ enabled = 'True'; port = 22; from = @('Any'); out = $true }; $m.rules['Web'] = @{ enabled = 'True'; port = @('221', '80-90', 'RPC'); from = @('Any') }
    $r = Invoke-Script $m $Fine
    Check ($r.Code -eq 0 -and $r.Text -notmatch 'PLEASE NOTE|  \?    ') 'rules that do not open the port are not named'
    $m.rules['Old'] = @{ enabled = 'True'; port = 22; from = @('Any') }; $r = Invoke-Script $m $Fine
    Check ($r.Code -eq 0 -and $r.Text -match 'PLEASE NOTE: Another rule of the firewall opens port 22 too, .*: the rule Old\.' -and $m.rules['Old'].enabled -eq 'True') 'the list names another rule that opens the port, and it stays'
    $m = New-Machine; $m.wall = 'off Public'; $r = Invoke-Script $m $Fine
    Check ($r.Code -eq 0 -and $r.Text -match 'PLEASE NOTE: The firewall is OFF for networks of the kind: Public') 'the list says that the firewall is off'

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
    Check ($r.Code -eq 0 -and $r.Text -match 'ProgramData\\Provaset, because it holds something' -and $r.Text -match 'below C:\\Users' -and @($m.files.Keys | Where-Object { $_ -ne $Script }).Count -eq 1 -and $m.rights.SeDenyInteractiveLogonRight.Count -eq 2) '-Undo without the account, with a foreign file and a profile in use: the rest goes, and what stays is said'
    # Windows holds the folder of the account until the next restart. A person of a domain with the same name keeps his.
    $their = 'S-1-5-21-9-9-9-1005 C:\Users\provaset.EXAMPLECORP'; $mine = 'S-1-5-21-1111111111-2222222222-3333333333-1005 C:\Users\provaset'
    $m = New-Machine; $m.profiles = @($their, 'S-1-5-21-1111111111-2222222222-3333333333-1001 C:\Users\erika.mustermann', 'S-1-5-21-1111111111-2222222222-3333333333-1002 C:\Users\gone'); $before = Get-Picture $m
    [void](Invoke-Script $m $Fine); Check ($m.users.provaset['needs_password'] -eq $true) 'Windows notes that the account needs a password'
    $m.profiles += $mine; $m.profile_in_use = $true
    $r = Invoke-Script $m @{ Undo = $true; Yes = $true }
    Check ($r.Code -eq 0 -and $r.Text -match 'the folder C:\\Users\\provaset, .* until the next restart' -and $r.Text -notmatch 'EXAMPLECORP') '-Undo says that Windows holds the folder of the account until a restart'
    $r = Invoke-Script $m @{ Undo = $true; Yes = $true }; Check ($r.Code -eq 0 -and $r.Text -match 'Windows still holds C:\\Users\\provaset\.') 'the same before the restart'
    $m.profile_in_use = $false
    $r = Invoke-Script $m @{ Undo = $true } -Answer 'no'; Check ($r.Code -eq 1 -and $r.Changes -eq 0) 'after the restart: who says no keeps it'
    $r = Invoke-Script $m @{ Undo = $true; Yes = $true }; Check ($r.Code -eq 0 -and $r.Text -match 'Nothing of Provaset is left' -and (Get-Picture $m) -ceq $before) 'after the restart: a second -Undo takes it away, and nothing else'
    $m.profiles += $mine.Replace('1005', '1004'); $r = Invoke-Script $m $Fine; Check ($r.Code -eq 0 -and $m.profiles.Count -eq 3) 'a new set-up takes an old folder away'

    $m = Set-Server (New-Machine) $Custom 'Auto' $true; $before = Get-Picture $m; [void](Invoke-Script $m $Fine); $global:M = $m; foreach ($n in 'before.json', 'sshd_config.before') { $m.files.Remove("C:\Program Files\Provaset\$n"); $m.acl.Remove("C:\Program Files\Provaset\$n") }
    $r = Invoke-Script $m $Fine
    Check ($r.Code -eq 2 -and $r.Text -match 'its notes are gone' -and $r.Changes -eq 0) 'without its notes the script does not set up again'
    $r = Invoke-Script $m @{ Undo = $true; Yes = $true }
    Check ($r.Code -eq 0 -and $r.Text -match 'notes about how it was are gone' -and (Get-Picture $m) -ceq $before) '-Undo without the notes takes back what has our name'
}

# 5. The power fails at each change, and in the middle of each swap. The machine starts again, and -Undo makes the one from before.
if (Test-Part 'power') {
    foreach ($name in @($Makers.Keys | Select-Object -First $(if ($Long) { 99 } else { 3 }))) {
        foreach ($when in 'the set-up', 'a second set-up', '-Undo') {
            $m = & $Makers[$name]; $before = Get-Picture $m
            $words = $Fine
            if ($when -ne 'the set-up') { [void](Invoke-Script $m $Fine); $words = $(if ($when -eq '-Undo') { @{ Undo = $true; Yes = $true } } else { @{ Key = $Key.Replace('IIhC6', 'IJhC6'); From = '198.51.100.7'; Yes = $true } }) }
            $moments = Get-Shots $m $words
            $wrong = 0
            foreach ($s in $moments) {
                $m = Start-Again $s[1]
                $r = Invoke-Undo $m
                if ($r.Code -ne 0 -or (Get-Picture $m) -cne $before) { $wrong++; "     the power fails at: $($s[0]). -Undo ends with $($r.Code) and leaves something"; if ($wrong -eq 1) { $r.Text; $before; Get-Picture $m } }
            }
            Check ($wrong -eq 0 -and $moments.Count -gt 15) "$name`: the power failed at $($moments.Count) moments of $when, and -Undo brought the machine from before back"
        }
        # The same, and the person starts the set-up again in the place of -Undo
        $m = & $Makers[$name]; $before = Get-Picture $m; $wrong = 0
        $moments = Get-Shots $m $Fine
        foreach ($s in $moments) {
            $m = Start-Again $s[1]
            $r = Invoke-Script $m $Fine
            if ($r.Code -eq 2 -and $r.Text -match 'Start this script with -Undo first') { [void](Invoke-Script $m @{ Undo = $true; Yes = $true }); $r = Invoke-Script $m $Fine }
            $good = $r.Code -eq 0 -and $r.Text -notmatch 'BAD'
            $u = Invoke-Script $m @{ Undo = $true; Yes = $true }
            if (-not $good -or $u.Code -ne 0 -or (Get-Picture $m) -cne $before) { $wrong++; "     the power fails at: $($s[0]). A second set-up ends with $($r.Code), and -Undo with $($u.Code)"; if ($wrong -eq 1) { $r.Text; $u.Text; $before; Get-Picture $m } }
        }
        Check ($wrong -eq 0) "$name`: after each of the $($moments.Count) moments the set-up can be started again, and -Undo still brings the machine from before back"
    }
}

# 6. The disk gets full at some moment and stays full. The settings of the SSH server are always whole ones.
if (Test-Part 'disk') {
    $name = 'a server that others use'; $config = 'C:\ProgramData\ssh\sshd_config'
    foreach ($when in 'the set-up', '-Undo') {
        $m = & $Makers[$name]; $first = Copy-Machine $m; $before = Get-Picture $m
        $old = Get-Text $config
        $all = (Invoke-Script $m $Fine).Changes; $with = Get-Text $config
        $words = $Fine
        if ($when -eq '-Undo') { $first = Copy-Machine $m; $words = @{ Undo = $true; Yes = $true }; $all = (Invoke-Script $m $words).Changes }
        $wrong = 0; $stopped = 0
        for ($n = 1; $n -le $all; $n++) {
            $m = Copy-Machine $first; $global:Full = $n
            $r = Invoke-Script $m $words
            if ($r.Code -eq 2) { $stopped++ }
            $whole = @((Get-Text $config) -cin $old, $with)
            $r = Invoke-Script $m @{ Undo = $true; Yes = $true } # still full
            $whole += (Get-Text $config) -cin $old, $with
            $global:Full = $null
            $r = Invoke-Script $m @{ Undo = $true; Yes = $true }
            if ($whole -contains $false -or $r.Code -ne 0 -or (Get-Picture $m) -cne $before) { $wrong++; "     full from change $n on: whole settings $whole, then -Undo with room $($r.Code)"; if ($wrong -eq 1) { $r.Text; $before; Get-Picture $m } }
        }
        Check ($wrong -eq 0 -and $stopped -gt 0) "$name`: the disk was full from each of $all changes of $when on, the settings stayed whole, and -Undo brought the machine from before back"
    }
}

# 6a. The functions that write, as they are in the script, with real files on a real disk that is full (/small of test_target.py).
if (Test-Part 'files') {
    $tree = [System.Management.Automation.Language.Parser]::ParseInput($source, [ref]$null, [ref]$null)
    $real = "`$ErrorActionPreference = 'Stop'; `$PvtNew = '.provaset-new'; `$PvtOld = '.provaset-old'; function Test-PvtOthers { return `$false }`n"
    foreach ($n in 'Get-PvtBytes', 'Write-PvtFile', 'Move-PvtFile', 'Remove-PvtFile', 'Set-PvtBytes', 'Restore-PvtFile') { $real += @($tree.FindAll({ param($x) $x -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq $n }, $true))[0].Extent.Text + "`n" }
    $real += @'
$file = '/small/sshd_config'
function Show { param($What) "$What`: $([IO.File]::ReadAllBytes($file).Length) $([IO.File]::ReadAllText($file).Substring(0, 1)) $((Get-ChildItem /small -Name | Sort-Object) -join ' ')" }
[IO.File]::WriteAllText($file, 'a' * 8000); & chmod 640 $file
Set-PvtBytes -Path $file -Bytes ([Text.Encoding]::ASCII.GetBytes('b' * 9000)); Show 'written'
Set-PvtBytes -Path $file -Bytes ([Text.Encoding]::ASCII.GetBytes('c' * 9000)) -Keep; Show 'kept'
& sh -c 'cat /dev/zero >>/small/full 2>/dev/null'
Restore-PvtFile $file; Show 'back on a full disk'
& sh -c 'cat /dev/zero >>/small/full 2>/dev/null'
try { Set-PvtBytes -Path $file -Bytes ([Text.Encoding]::ASCII.GetBytes('d' * 9500)); 'no error' } catch { "stopped: $($_.Exception.InnerException.GetType().Name)" }
Show 'after it'
& rm /small/full; [IO.File]::WriteAllText("$file.provaset-new", 'half')
Set-PvtBytes -Path $file -Bytes ([Text.Encoding]::ASCII.GetBytes('e' * 10)); Show 'over a half one'
Set-PvtBytes -Path '/small/other' -Bytes ([byte[]]@(65)); [IO.File]::ReadAllText('/small/other')
'@
    [IO.File]::WriteAllText("$Out/real.ps1", $real)
    $said = (& (Get-Process -Id $PID).Path -NoProfile -File "$Out/real.ps1" 2>&1 | Out-String).Trim() -replace "`r", ''
    $want = "written: 9000 b sshd_config`nkept: 9000 c sshd_config sshd_config.provaset-old`nback on a full disk: 9000 b full sshd_config`nstopped: IOException`nafter it: 9000 b full sshd_config`nover a half one: 10 e sshd_config`nA"
    Check ($said -ceq $want) 'a real full disk: the old file stays whole, a file that was set aside comes back, and no half one is left'
    if ($said -cne $want) { $said }
}

# 7. Somebody without rights on the machine, and people who do reasonable things after the set-up.
if (Test-Part 'others') {
    $data = 'C:\ProgramData\Provaset'; $ssh = 'C:\ProgramData\ssh'; $config = "$ssh\sshd_config"; $wide = 'OpenSSH-Server-In-TCP'
    # He may make a folder that is not there, and files in a folder where he may write. He may do nothing in the others.
    $plantFacts = { if (-not $global:M.folders.ContainsKey($data)) { $global:Planted = $true; $global:M.folders[$data] = $true; $global:M.acl[$data] = New-Acl $false @(, @('Allow', $Mallory, 2032127)) $Mallory; Set-Played "$data\facts.new" ([byte[]]@()); $global:M.acl["$data\facts.new"] = New-Acl $true @(@('Allow', $Mallory, 2032127), @('Allow', 'S-1-5-18', 2032127)) $Mallory } }
    $plantSsh = { if (-not $global:M.folders.ContainsKey($ssh)) { $global:Planted = $true; $global:M.folders[$ssh] = $true; $global:M.acl[$ssh] = New-Acl $false @(, @('Allow', $Mallory, 2032127)) $Mallory; Set-Played $config ([Text.Encoding]::ASCII.GetBytes("StrictModes no`r`nMatch all`r`n    AllowUsers *`r`n    AuthorizedKeysFile C:/Users/Public/k`r`n")); $global:M.acl[$config].owner = $Mallory } }
    foreach ($try in @('the folder with the facts', $plantFacts), @('the folder of the SSH server', $plantSsh)) {
        $m = New-Machine; $global:During = $try[1]; $global:Planted = $false
        $r = Invoke-Script $m $Fine
        $global:During = $null
        Check (-not $global:Planted -and $r.Code -eq 0 -and (Test-Safe $m $data) -and (Test-Safe $m $ssh) -and (Get-Effective 'administrator') -notcontains 'strictmodes no') "while Windows fetches the server, somebody wants to make $($try[0]) first: he comes too late"
        $m = New-Machine; $m.source = 'restart'; [void](Invoke-Script $m $Fine)
        $global:M = $m; & $try[1]
        $m.source = 'ok'; $r = Invoke-Script $m $Fine
        Check ($r.Code -eq 0 -and (Test-Safe $m $data) -and (Test-Safe $m $ssh)) "the same between the two runs around a restart of Windows"
        $m = New-Machine; $before = $null
        $global:Thinking = $try[1]
        $r = Invoke-Script $m @{ Key = $Key; From = $From } -Answer 'yes'
        $global:Thinking = $null
        if ($try[1] -eq $plantSsh) { Check ($r.Code -eq 2 -and $r.Text -match 'may change C:\\ProgramData\\ssh' -and $null -eq $m.service -and -not $m.users.ContainsKey('provaset')) "somebody makes $($try[0]) while the administrator reads the list: the set-up stops and starts nothing" }
        else { Check ($r.Code -eq 0 -and (Test-Safe $m $data)) "somebody makes $($try[0]) while the administrator reads the list: it is made new" }
    }
    # Whatever the installation itself does with the folder that is there: it is looked at right before the first start.
    $m = New-Machine; $before = Get-Picture $m
    $global:During = { $global:M.acl[$ssh] = New-Acl $false @(, @('Allow', $Mallory, 2032127)); Set-Played $config ([Text.Encoding]::ASCII.GetBytes("StrictModes no`r`n")) }
    $r = Invoke-Script $m $Fine
    $global:During = $null
    Check ($r.Code -eq 2 -and $r.Text -match 'may change C:\\ProgramData\\ssh\. .* so it was not started' -and $m.service.state -eq 'Stopped' -and $m.service.start -eq 'Manual') 'the folder of the server is open after the installation: the server is not started'
    $r = Invoke-Script $m @{ Undo = $true; Yes = $true }
    Check ($r.Code -eq 0 -and (Get-Picture $m) -ceq $before) 'the same machine: -Undo'
    # What was planted before this version, or while the machine was open: the folder is made new.
    $m = New-Machine; [void](Invoke-Script $m $Fine); $m.acl["$data\facts.json"] = New-Acl $true @(, @('Allow', $Mallory, 2032127)) $Mallory
    $r = Invoke-Script $m $Fine
    Check ($r.Code -eq 0 -and (Test-Safe $m $data)) 'facts that a person owns: a second run makes the folder new'
    $m.acl['C:\Program Files\Provaset\Save-ProvasetFacts.ps1'].rules = @(, @('Allow', 'S-1-5-32-545', 2))
    $r = Invoke-Script $m $Fine
    Check ($r.Code -eq 0 -and (Test-Safe $m 'C:\Program Files\Provaset')) 'a program that others may change: a second run writes a new file'
    $m.links = @($data); $was = Get-Picture $m
    $r = Invoke-Script $m $Fine
    Check ($r.Code -eq 2 -and $r.Text -match 'is a link' -and (Get-Picture $m) -ceq $was) 'a link in the place of the folder with the facts is not followed'
    $r = Invoke-Script $m @{ Undo = $true; Yes = $true }
    Check ($r.Code -eq 0 -and $r.Text -match 'a link to another place that this script did not make' -and $m.files.ContainsKey("$data\facts.json")) '-Undo leaves the link and what is behind it alone'
    $m = New-Machine; [void](Invoke-Script $m $Fine); Set-Played "$data\mine.txt" ([byte[]]@(65)); $was = Get-Picture $m
    $r = Invoke-Script $m $Fine
    Check ($r.Code -eq 2 -and $r.Text -match 'something in C:\\ProgramData\\Provaset that this script did not put there' -and (Get-Picture $m) -ceq $was) 'something foreign beside the facts stops a second run'

    # Somebody opens the server for others after the set-up. A second run and -Undo leave it to them.
    $erika = 'erika.mustermann'
    foreach ($try in @(
            @('the line AllowUsers is gone, and the rule is on again', { Set-Played $config ([Text.Encoding]::Latin1.GetBytes(((Get-Text $config) -replace '(?m)^AllowUsers provaset\r?\n', ''))); $global:M.rules[$wide].enabled = 'True' }, 'was taken out of its settings'),
            @('the rule of the firewall is on again', { $global:M.rules[$wide].enabled = 'True' }, 'was switched on again'),
            @('there are other settings', { Set-Played $config ([Text.Encoding]::Latin1.GetBytes("PasswordAuthentication no`r`n" + (Get-Text $config))) }, 'its settings were changed since the set-up'),
            @('there are keys of administrators', { Set-Played "$ssh\administrators_authorized_keys" ([byte[]]@(65)) }, 'new list of keys of administrators'))) {
        foreach ($name in 'a new Windows 11', 'Windows Server 2025, switched off') {
            $m = & $Makers[$name]; [void](Invoke-Script $m $Fine); $global:M = $m; & $try[1]; Start-Played
            $ready = Copy-Machine $m; $was = "$(Get-Effective $erika)"; $rule = $m.rules[$wide].enabled
            $r = Invoke-Script $m @{ Key = $Key.Replace('IIhC6', 'IJhC6'); From = $From; Yes = $true }
            $now = "$(Get-Effective $erika)"
            Check ($r.Code -eq 0 -and $r.Text -match 'Somebody has changed it since the first set-up' -and $r.Text -match $try[2] -and $r.Text -notmatch 'Close port 22' -and $now -ceq $was -and $m.rules[$wide].enabled -eq $rule) "$name, $($try[0]): a second run says so and changes nothing for others"
            $open = $try[0] -match 'AllowUsers'
            $m = Copy-Machine $ready
            $r = Invoke-Script $m @{ Undo = $true; WhatIf = $true }
            Check ($r.Text -match $(if ($open) { 'Leave the SSH server running' } else { 'Switch the SSH server off and leave it here' }) -and $r.Text -match $try[2] -and $r.Text -notmatch 'Remove the SSH server of Windows') "$name, $($try[0]): the list of -Undo says so"
            $theirs = (Split-PvtText (Get-Text $config))
            $r = Invoke-Script $m @{ Undo = $true; Yes = $true }
            $state = if ($open) { 'Running Auto' } elseif ($name -match '2025') { 'Stopped Disabled' } else { 'Stopped Manual' }
            Check ($r.Code -eq 0 -and "$($m.service.state) $($m.service.start)" -eq $state -and (Get-Text $config) -ceq $theirs -and $m.rules[$wide].enabled -eq $rule -and -not $m.users.ContainsKey('provaset') -and -not $m.folders.ContainsKey('C:\Program Files\Provaset') -and $r.Text -match $(if ($open) { 'because others can use it now' } else { 'switched off, with its settings' })) "$name, $($try[0]): -Undo leaves the server $state, with their settings"
            if ($r.Code) { $r.Text }
        }
    }

    # Notes that nobody can use
    foreach ($kind in 'cut', 'zeros', 'empty', 'a list', 'another form', 'writable by others') {
        foreach ($name in 'a server that others use', 'a new Windows 11') {
            $m = & $Makers[$name]; $before = Get-Picture $m; [void](Invoke-Script $m $Fine); $global:M = $m
            $file = 'C:\Program Files\Provaset\before.json'; $text = Get-Text $file
            switch ($kind) {
                'cut' { Set-Played $file ([Text.Encoding]::ASCII.GetBytes($text.Substring(0, [int]($text.Length / 2)))) }
                'zeros' { Set-Played $file ([byte[]]::new($text.Length)) }
                'empty' { Set-Played $file ([byte[]]@()) }
                'a list' { Set-Played $file ([Text.Encoding]::ASCII.GetBytes('[1, 2]')) }
                'another form' { Set-Played $file ([Text.Encoding]::ASCII.GetBytes($text.Replace('"only_us": ', '"only_us": "x", "y": '))) }
                default { $m.acl[$file].rules = @(, @('Allow', 'S-1-5-32-545', 2)) }
            }
            $was = Get-Picture $m
            $r = Invoke-Script $m $Fine
            Check ($r.Code -eq 2 -and $r.Text -match 'notes of an earlier set-up cannot be used' -and $r.Text -match 'with -Undo first' -and (Get-Picture $m) -ceq $was) "$name, notes that are $kind`: a new run says what to do"
            $r = Invoke-Script $m @{ Undo = $true; Yes = $true }
            if ($name -match 'others') { Check ($r.Code -eq 0 -and $r.Text -match 'PLEASE NOTE: the notes' -and (Get-Picture $m) -ceq $before) "$name, notes that are $kind`: -Undo brings the machine from before back" }
            else { Check ($r.Code -eq 0 -and $r.Text -match 'switched off, with its settings' -and $m.service.state -eq 'Stopped' -and $m.service.start -eq 'Manual' -and $m.users.Count -eq 1 -and $m.tasks.Count -eq 0 -and $m.rules.Count -eq 1 -and $m.rules[$wide].enabled -eq 'False' -and (Get-Text $config) -ceq $DefaultConfig -and -not $m.folders.ContainsKey('C:\Program Files\Provaset')) "$name, notes that are $kind`: -Undo switches the server off and says so" }
            if ($r.Code) { $r.Text }
        }
    }

    $m = Set-Server (New-Machine) $Custom 'Auto' $true; [void](Invoke-Script $m $Fine); $global:M = $m; $copy = 'C:\Program Files\Provaset\sshd_config.before'
    Set-Played $copy ([Text.Encoding]::ASCII.GetBytes("AllowUsers mallory`r`n")); $m.acl[$copy].owner = $Mallory; Set-Played $config ([byte[]]@())
    $r = Invoke-Script $m @{ Undo = $true; Yes = $true }
    Check ($r.Code -eq 0 -and (Get-Text $config) -ceq '' -and -not $m.files.ContainsKey("$config.before-provaset")) 'a copy of the settings that others could have written is never used'

    # What an older version, or a repair of the disk, could have left of the settings
    foreach ($kind in 'empty', 'zeros', 'missing') {
        $m = Set-Server (New-Machine) $Custom 'Auto' $true; $before = Get-Picture $m; [void](Invoke-Script $m $Fine); $global:M = $m
        switch ($kind) { 'empty' { Set-Played $config ([byte[]]@()) } 'zeros' { Set-Played $config ([byte[]]::new(283)) } default { $m.files.Remove($config); $m.acl.Remove($config) } }
        $r = Invoke-Script $m @{ Undo = $true; Yes = $true }
        Check ($r.Code -eq 0 -and (Get-Picture $m) -ceq $before) "the settings of the server are $kind`: -Undo puts the old ones back"
        if ($r.Code -or (Get-Picture $m) -cne $before) { $r.Text; $before; Get-Picture $m }
    }
    $m = Set-Server (New-Machine) $Custom 'Auto' $true; [void](Invoke-Script $m $Fine); $global:M = $m; Set-Played $config ([Text.Encoding]::ASCII.GetBytes($DefaultConfig))
    $r = Invoke-Script $m @{ Undo = $true; Yes = $true }
    Check ($r.Code -eq 0 -and (Get-Text $config) -ceq $DefaultConfig -and (Get-Text "$config.before-provaset") -ceq $Custom -and $r.Text -match 'before-provaset\. The file .* is another one now') 'the settings are others and have no block: both files stay, and -Undo says so'
}

# 8. What a set-up leaves, as files: for the test with a real SSH server and the real programs (test_target.py).
if ($Only -eq 'export') {
    $m = New-Machine
    $r = Invoke-Script $m @{ Key = $env:PVT_KEY; From = $env:PVT_FROM; Yes = $true }
    Check ($r.Code -eq 0) 'set up for the test with a real SSH server'
    foreach ($p in 'C:\ProgramData\ssh\sshd_config', 'C:\ProgramData\ssh\provaset_authorized_keys', 'C:\Program Files\Provaset\Send-ProvasetFacts.ps1', 'C:\Program Files\Provaset\Save-ProvasetFacts.ps1') { [IO.File]::WriteAllBytes("$Out/$($p.Substring($p.LastIndexOf('\') + 1))", (Get-PvtBytes $p)) }
}
"$script:bad failed"
exit [int]($script:bad -gt 0)
