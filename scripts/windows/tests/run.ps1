# Runs both scripts against invented machines, in PowerShell 7 on Linux. test_windows.py starts it in a
# container without a network. It shows that the logic holds, not that the scripts work on Windows:
# Windows PowerShell 5.1, the registry and the rights of Windows are not here.
param([string]$Out = '/out')
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$windows = Split-Path $here
$script:bad = 0
function Check { param([bool]$Good, [string]$What) if ($Good) { "ok   $What" } else { "FAIL $What"; $script:bad++ } }

# A copy of each script with the fakes behind its reader part.
$end = '# endregion PROVASET READER'
foreach ($name in 'Read-ProvasetFacts', 'Record-Provaset') {
    $text = [IO.File]::ReadAllText("$windows/$name.ps1")
    [IO.File]::WriteAllText("$Out/$name.ps1", $text.Replace($end, "$end`n. $here/fakes.ps1"))
}
$pwsh = (Get-Process -Id $PID).Path
function Start-Script {
    param([string]$Name, [string]$Machine, [string[]]$Arguments, [string]$In = '')
    $env:PVS_MACHINE = "$here/machines/$Machine.json"
    $text = ($In | & $pwsh -NoProfile -File "$Out/$Name.ps1" @Arguments 2>&1 | Out-String)
    return @{ Code = $LASTEXITCODE; Text = $text }
}

# 1. Every machine: the reader gives one document, the recorder writes the same answers.
$machines = Get-ChildItem "$here/machines/*.json" | ForEach-Object BaseName
foreach ($m in $machines) {
    New-Item -ItemType Directory "$Out/$m" | Out-Null
    $r = Start-Script 'Read-ProvasetFacts' $m @()
    $lines = $r.Text.Trim() -split "`r?`n"
    Check ($r.Code -eq 0 -and $lines[0] -eq '-----BEGIN PROVASET FACTS-----' -and $lines[-1] -eq '-----END PROVASET FACTS-----') "$m`: the reader prints one document"
    Check (-not $r.Text.Contains('MARKER')) "$m`: no planted word in the output of the reader"
    $w = Start-Script 'Record-Provaset' $m @('-Test', 'W1', '-Folder', "$Out/$m", '-Yes')
    $file = @(Get-ChildItem "$Out/$m/provaset-facts-W1-*.json")
    Check ($w.Code -eq 0 -and $file.Count -eq 1) "$m`: the recorder writes one file"
    if ($file.Count -ne 1) { $w.Text; continue }
    $all = $w.Text + [IO.File]::ReadAllText($file[0].FullName)
    $env:PVS_MACHINE = "$here/machines/$m.json"
    foreach ($word in 'MARKER', 'mustermann', 'EXAMPLECORP', 'PVS-HOST', '10.20.30.40', '1c2b', 'S-1-5-21', 'S-1-5-32') { Check (-not $all.Contains($word)) "$m`: no '$word' on the screen or in the file" }
    Copy-Item $file[0].FullName "$Out/$m.json"
}

# 2. The conversation.
$dir = New-Item -ItemType Directory "$Out/talk"
$m = 'server-2022-administrator'
$r = Start-Script 'Record-Provaset' $m @('-WhatIf', '-Folder', $dir)
Check ($r.Code -eq 0 -and $r.Text -match 'Nothing was read' -and $r.Text -match 'It will read') '-WhatIf shows the plan and stops'
$r = Start-Script 'Record-Provaset' 'no-such-machine' @('-WhatIf')
Check ($r.Text -notmatch 'answers') '-WhatIf reads nothing'
foreach ($answer in 'no', '', 'maybe') {
    $r = Start-Script 'Record-Provaset' $m @('-Folder', $dir) $answer
    Check ($r.Code -eq 1 -and $r.Text -match 'Nothing was read and nothing was written') "the answer '$answer' stops before reading"
}
$r = Start-Script 'Record-Provaset' $m @('-Folder', $dir) "yes`nno"
Check ($r.Code -eq 1 -and $r.Text -match 'No file was written' -and $r.Text -notmatch 'wrote this one file|apart from') 'who says no at the end is not told about a new file'
$env:PVS_MACHINE = "$here/machines/$m.json"
$text = (sh -c "'$pwsh' -NoProfile -File '$Out/Record-Provaset.ps1' -Folder '$dir' < /dev/null" 2>&1 | Out-String)
Check ($LASTEXITCODE -ne 0 -and $text -match 'Reason: Nobody can be asked in this window.*-Yes') 'without a person the script says that -Yes is needed'
Check (@(Get-ChildItem $dir).Count -eq 0) 'none of this left a file'

# Nothing that the owner is asked to report holds the folder, which can hold a name.
function Test-Report {
    param($Run, [string]$Want, [string]$What)
    $lines = @($Run.Text -split "`r?`n")
    $reason = @($lines -match '^Reason: ')
    $mine = @($lines -match '^Only for you')
    Check ($Run.Code -eq 2 -and $Run.Text -match 'WROTE NOTHING' -and $reason.Count -eq 1 -and $reason[0] -match $Want) "$What`: explained"
    Check (@($lines | Where-Object { $_ -notin $mine -and $_ -match 'Mustermann|talk' }).Count -eq 0) "$What`: no name of the folder in what is reported"
}
Test-Report (Start-Script 'Record-Provaset' $m @('-Folder', "$dir/Erika Mustermann", '-Yes')) 'The folder does not exist' 'a folder that does not exist'
Test-Report (Start-Script 'Record-Provaset' $m @('-Folder', 'Mustermann:\x', '-Yes')) 'The folder does not exist' 'a drive that does not exist'
foreach ($far in '\\server\Mustermann', '//server/Mustermann', '\\?\UNC\server\Mustermann', 'Microsoft.PowerShell.Core\FileSystem::\\server\Mustermann') {
    Test-Report (Start-Script 'Record-Provaset' $m @('-Folder', $far, '-Yes')) 'on another computer' "the folder $far"
}
# A folder on this disk that leads to another computer, itself or through a folder above it.
$away = New-Item -ItemType Directory "$Out/away/below" -Force
New-Item -ItemType SymbolicLink -Path "$dir/link" -Target "$Out/away" | Out-Null
foreach ($far in "$dir/link", "$dir/link/", "$dir/link/below", "$dir/link/not there") { Test-Report (Start-Script 'Record-Provaset' $m @('-Folder', $far, '-Yes')) 'is a link to another place' "the folder $($far.Substring($dir.FullName.Length))" }
Check (@(Get-ChildItem $away.Parent -Recurse -File).Count -eq 0) 'no file behind a link'
Remove-Item "$dir/link"
if (Test-Path /small) {
    # 4 KB: less than one file. On Linux the number of the error is another one than on Windows.
    $full = New-Item -ItemType Directory '/small/Erika Mustermann'
    $r = Start-Script 'Record-Provaset' $m @('-Folder', $full, '-Yes')
    Check ($r.Code -eq 2 -and $r.Text -match 'WROTE NOTHING' -and @(($r.Text -split "`n") -match '^Reason: .*Mustermann').Count -eq 0) 'a full disk is explained without the folder'
    Check (@(Get-ChildItem $full).Count -eq 0) 'a full disk leaves no half file'
}
else { 'SKIP the full disk: /small is not there' }
[void](Start-Script 'Record-Provaset' $m @('-Test', 'W5-before', '-Folder', $dir, '-Yes'))
$first = Get-FileHash "$dir/provaset-facts-W5-before-administrator.json"
$r = Start-Script 'Record-Provaset' $m @('-Test', 'W5-before', '-Folder', $dir, '-Yes')
Check ((Get-FileHash $first.Path).Hash -eq $first.Hash -and (Test-Path "$dir/provaset-facts-W5-before-administrator-2.json")) 'an older file is never touched'
Check ($r.Text -match 'Reading the list of updates' -and $r.Text.IndexOf('Reading the list of updates') -gt $r.Text.IndexOf('Reading whether a restart')) 'a person sees what is being read, and the list of updates comes last'
$r = Start-Script 'Record-Provaset' $m @('-Test', 'W9')
Check ($r.Code -ne 0) 'an unknown test is refused'
$r = Start-Script 'Record-Provaset' 'server-2022-standard' @('-Folder', $dir, '-Yes')
Check ($r.Text -match 'Did not work:\s+0\b' -and $r.Text -match 'Refused or not shown:\s+[1-9]') 'what an ordinary account does not see is no mistake'

# The own PC: what tells about the person is read and not kept, and the rest is as in every other file.
$env:PVS_MACHINE = "$here/machines/windows-11-24h2-arm64.json"
$private = 'net.listeners', 'update.last_boot', 'update.started_at', 'rights.uninstall_64', 'rights.uninstall_32'
$own = New-Item -ItemType Directory "$Out/own"
foreach ($step in 'W1', 'W1-own-pc') { $r = Start-Script 'Record-Provaset' 'windows-11-24h2-arm64' @('-Test', $step, '-Folder', $own, '-Yes') }
$w1, $pc = foreach ($step in 'W1', 'W1-own-pc') { (Get-Content "$own/provaset-facts-$step-administrator.json" -Raw | ConvertFrom-Json -AsHashtable).answers }
$changed = @($w1.Keys | Where-Object { ($w1[$_] | ConvertTo-Json -Depth 9) -ne ($pc[$_] | ConvertTo-Json -Depth 9) } | Sort-Object)
Check (($changed -join ' ') -eq (@($private | Sort-Object) -join ' ') -and $w1.Count -eq $pc.Count) "the own PC: these answers differ and no other: $changed"
Check (@($private | Where-Object { $w1[$_].state -ne 'ok' -or $pc[$_].state -ne 'failed' -or $pc[$_].why -ne 'NotKept' -or $pc[$_].Contains('value') }).Count -eq 0) 'the own PC: only that the account may read them is in the file'
Check ($r.Code -eq 0 -and $r.Text -match 'own PC. So the open ports' -and $r.Text -match 'Read and not kept:\s+5\. They stay' -and $r.Text -notmatch '\(NotKept\)' -and $r.Text -notmatch '49667|2026-01-14') 'the own PC: the screen says so, and shows none of them'
$r = Start-Script 'Record-Provaset' 'server-2022-standard' @('-Test', 'W1-own-pc', '-Folder', $own, '-Yes')
$std = (Get-Content "$own/provaset-facts-W1-own-pc-standard.json" -Raw | ConvertFrom-Json -AsHashtable).answers
$plain = (Get-Content "$Out/server-2022-standard.json" -Raw | ConvertFrom-Json -AsHashtable).answers
Check (@($private | Where-Object { $plain[$_].state -ne 'ok' -and ($plain[$_] | ConvertTo-Json) -ne ($std[$_] | ConvertTo-Json) }).Count -eq 0) 'the own PC: what was refused or missing says so'
$r = Start-Script 'Record-Provaset' $m @('-WhatIf')
Check ($r.Text -notmatch 'own PC') 'no other step speaks of the own PC'

# A secret that got through every form is stopped, and the question is named.
$leak = Get-Content "$here/machines/$m.json" -Raw | ConvertFrom-Json -AsHashtable
$leak['leak'] = 'PVS-MARKER-7431'
$leak | ConvertTo-Json -Depth 20 | Set-Content "$Out/leak.json"
$env:PVS_MACHINE = "$Out/leak.json"
$text = (& $pwsh -NoProfile -File "$Out/Record-Provaset.ps1" -Folder "$Out/talk" -Test W4 -Yes 2>&1 | Out-String)
Check ($LASTEXITCODE -eq 3 -and $text -match 'STOPPED.*Question: rights\.smb_settings\.' -and -not $text.Contains('MARKER') -and @(Get-ChildItem $dir -Filter '*W4*').Count -eq 0) 'a secret stops the script, with the name of the question and without its answer'
$text = (& $pwsh -NoProfile -File "$Out/Read-ProvasetFacts.ps1" 2>&1 | Out-String)
Check ($LASTEXITCODE -eq 2 -and $text -match 'PROVASET FAILED' -and -not $text.Contains('MARKER')) 'a secret stops the reader too'

# A machine with a rule that limits scripts: the reason is shown, and no second error behind it.
$text = (& $pwsh -NoProfile -Command "`$ExecutionContext.SessionState.LanguageMode = 'ConstrainedLanguage'; & '$windows/Record-Provaset.ps1' -Folder '$dir' -Yes" 2>&1 | Out-String)
Check ($text -match 'Reason: A rule on this machine limits' -and $text -match 'Please report the line' -and $text -notmatch 'InvalidOperation|Cannot invoke') 'a machine that limits scripts is explained'

# 3. Each single answer: altered copies of one machine.
$env:PVS_MACHINE = "$here/machines/$m.json"
Set-StrictMode -Version 2.0
$region = [regex]::Match([IO.File]::ReadAllText("$windows/Read-ProvasetFacts.ps1"), '(?s)# region PROVASET READER.*?# endregion PROVASET READER').Value
[IO.File]::WriteAllText("$Out/region.ps1", $region)
. "$Out/region.ps1"
# The functions that the fakes replace: those that can run on Linux do, and the registry says that it is not here.
[IO.File]::WriteAllText("$Out/lines.txt", "one`r`ntwo`r`n")
Check (@(Get-PvsLines -Path "$Out/lines.txt").Count -eq 2) 'lines of a file are read'
Test-PvsOpen -Path "$Out/lines.txt"
Check ((Read-PvsFile -Path "$Out/none.txt" -What 'open').state -eq 'missing' -and (Read-PvsFile -Path "$Out/no/such.txt" -What 'open').state -eq 'missing') 'a file and a folder that are not there are missing'
Check ((Get-PvsFileVersion -Path "$PSHOME/System.Management.Automation.dll") -match '^7\.[0-9]+\.[0-9]+\.[0-9]+$') 'the version of a file is read'
foreach ($place in 'system', 'programs', 'data') { [void](Get-PvsPlace $place) }
$a = Read-PvsValue -Path 'SOFTWARE\X' -Name 'Y' -Form 'number'
Check ($a.state -eq 'failed' -and $a.why -eq 'PlatformNotSupportedException') 'a system without a registry is no system without settings'
. "$here/fakes.ps1"
$wrong = 0
foreach ($id in $PvsValues.Keys) {
    $path, $name, $form = $PvsValues[$id]
    $old = $Machine.registry[$path]
    foreach ($try in @(@('gone', $null, 'missing'), @('no key', '-', 'missing'), @('refused', '!', 'refused'), @('planted', 'PVS-MARKER-7431', 'failed'), @('cut off', '20', 'failed'), @('two lines', "24H2`n", 'failed'), @('a list', @('a', 'b'), 'failed'), @('bytes', [byte[]](1, 2), 'failed'))) {
        $Machine.registry[$path] = @{ $name = $try[1] }
        $Machine.refused_keys = @()
        if ($try[0] -eq 'gone') { $Machine.registry[$path] = @{} }
        if ($try[0] -eq 'no key') { $Machine.registry.Remove($path) }
        if ($try[0] -eq 'refused') { $Machine.refused_keys = @($path) }
        $a = Read-PvsValue -Path $path -Name $name -Form $form
        $want = $try[2]
        if ($form -eq 'number or text' -and $try[0] -eq 'cut off') { $want = 'ok' } # it is a number there
        if ($a.state -ne $want -or $a.state -ne 'ok' -and $a.Contains('value')) { $wrong++; "FAIL $id $($try[0]): $($a.state), want $want" }
    }
    $Machine.registry[$path] = $old
    $Machine.refused_keys = @()
}
Check ($wrong -eq 0) "missing, refused and unusable stay apart for $($PvsValues.Count) values"
Check ((ConvertTo-PvsForm -Value (-1) -Form 'number').value -eq 4294967295) 'a number of the registry has no sign'
Check ((ConvertTo-PvsForm -Value 0 -Form 'opposite').value -eq 1 -and (ConvertTo-PvsForm -Value 1 -Form 'opposite').value -eq 0) 'the opposite of a setting'

foreach ($word in 'ServerStandard', 'ServerDatacenter', 'ServerStandardEval', 'ServerDatacenterEval', 'ServerStandardEvalCor', 'ServerStandardCor', 'ServerDatacenterACor', 'ServerTurbine', 'ServerTurbineCor', 'ServerAzureStackHCICor', 'ServerSolution', 'ServerRdsh', 'Enterprise', 'EnterpriseN', 'EnterpriseS', 'EnterpriseSN', 'EnterpriseEval', 'EnterpriseSEval', 'EnterpriseSNEval', 'EnterpriseG', 'Professional', 'ProfessionalN', 'ProfessionalWorkstation', 'ProfessionalEducationN', 'ProfessionalSingleLanguage', 'ProfessionalCountrySpecific', 'Education', 'Core', 'CoreN', 'CoreSingleLanguage', 'CoreCountrySpecific', 'IoTEnterprise', 'IoTEnterpriseS', 'IoTEnterpriseSK', 'CloudEdition', 'CloudEditionN', 'PPIPro') {
    Check ((ConvertTo-PvsForm -Value $word -Form $PvsEdition).state -eq 'ok') "the edition $word is known"
}
foreach ($word in 'ErikaMustermann', 'ServerErikaMustermann', 'ServerSVEN', 'WIN7QK2P0VTR5B', 'Hunter2Hunter2', '48756e74657232', 'ABCDEFGHIJKLMNOPQRSTUVWXY', ('AKIA' + 'IOSFODNN7EXAMPLE'), '001122AABBCC', '004930123456', 'Server2022', 'serverstandard', 'Server', '', "ServerStandard`n", ('Server' + 'Standard' * 6)) {
    $want = if ($word -eq 'Server') { 'ok' } else { 'failed' }
    Check ((ConvertTo-PvsForm -Value $word -Form $PvsEdition).state -eq $want) "the edition '$($word.Trim())': $want"
}
foreach ($pair in @('12/9/2026', '2026-12-09'), @('9.12.2026', '2026-12-09'), @('09-12-2026', '2026-12-09'), @('2026-12-09', '2026-12-09'), @('01dd87d4d0fc6000', '2026-12-09'), @('13/12/2026', ''), @('31.02.2026', ''), @('', ''), @('Erika', ''), @('12/9/1970', ''), @('ffffffffffffffff', '')) {
    Check ([string](ConvertTo-PvsDay $pair[0]) -eq $pair[1]) "the day of '$($pair[0])' is '$($pair[1])'"
}

# The boot event, the packages and the sign of the update agent.
$old = $Machine.started
foreach ($try in @(@('none', $null, 'missing'), @('refused', 'refused', 'refused'), @('empty', @{}, 'failed'), @('text', @{ MajorVersion = '10'; MinorVersion = '0'; BuildVersion = 'PVS-MARKER-7431'; QfeVersion = '1'; StartTime = 'PVS-MARKER-7431' }, 'failed'))) {
    $Machine['started'] = $try[1]; $a = @{}; Read-PvsStarted -Answers $a
    Check ($a['update.started_build'].state -eq $try[2] -and $a['update.started_at'].state -eq $try[2]) "the last start, $($try[0]): $($try[2])"
}
$Machine['started'] = $old
$a = @{}; Read-PvsStarted -Answers $a
Check ($a['update.started_build'].value -eq '10.0.20348.6016' -and $a['update.started_at'].value -eq '2026-12-09T03:12:44Z') 'the build that was started last'
$Machine.refused_keys = @("$PvsCbs\Packages"); Check ((Read-PvsRollups).state -eq 'refused') 'packages that are refused'
$one = @($Machine.registry.Keys | Where-Object { $_ -match 'RollupFix' })[0]
$Machine.refused_keys = @($one); Check ((Read-PvsRollups).state -eq 'refused') 'one package that is refused'
$Machine.refused_keys = @()
$a = Read-PvsRollups
Check (@($a.value).Count -eq 2 -and @($a.value | Where-Object { $_.version -eq '20348.6016.1.8' -and $_.state -eq 112 -and $_.at -eq '2026-12-09T02:00:00Z' }).Count -eq 1) 'the monthly updates in the store, and no other package'
foreach ($try in @($true, 'ok'), @(1, 'failed'), @('yes', 'failed'), @('refused', 'refused')) { $Machine['agent'] = $try[0]; Check ((Read-PvsAgentRestart).state -eq $try[1]) "the update agent says $($try[0]): $($try[1])" }
$Machine.Remove('agent'); $a = Read-PvsAgentRestart
Check ($a.state -eq 'failed' -and $a.why -eq 'COMException.OperationStopped.0x80070422') 'an error keeps its number'
$Machine['agent'] = $false

# The list of waiting renames: there, not there, and not known.
foreach ($try in @('gone', $null, 'ok', $false), @('a list', @('\??\C:\x', ''), 'ok', $true), @('refused', '!', 'refused', $null), @('broken', '!', 'failed', $null)) {
    $key = "$PvsControl\Session Manager"; $old = $Machine.registry[$key]
    $Machine.registry[$key] = @{ PendingFileRenameOperations = $try[1] }
    if ($try[0] -eq 'refused') { $Machine.refused_keys = @($key) }
    if ($try[0] -eq 'broken') { $Machine['broken_keys'] = @($key) }
    $a = (Get-PvsAnswers -Account 'administrator')['update.file_renames']
    Check ($a.state -eq $try[2] -and ($a.state -ne 'ok' -or $a.value -eq $try[3])) "waiting renames, $($try[0]): $($try[2])"
    $Machine.registry[$key] = $old; $Machine.refused_keys = @(); $Machine['broken_keys'] = @()
}

# The kind of login.
$old = $Machine.sids
foreach ($pair in @('S-1-5-4', 'interactive'), @('S-1-5-2', 'network'), @('S-1-5-3', 'batch'), @('S-1-5-6', 'service'), @('S-1-1-0', 'other')) {
    $Machine['sids'] = @('S-1-5-21-1-2-3-1001', 'S-1-1-0', $pair[0]); $a = @{}; Read-PvsRun -Answers $a
    Check ($a['run.login'].value -eq $pair[1] -and -not $a['run.admin_unused'].value) "the login $($pair[1])"
}
$Machine['sids'] = $old
$Machine['sids_unused'] = @('S-1-5-114', 'S-1-5-32-544'); $a = @{}; Read-PvsRun -Answers $a
Check ($a['run.admin_unused'].value) 'an administrator who does not use the rights is seen'
$Machine['sids_unused'] = @()

# Missing, refused and broken stay apart for the commands of the management interface too.
$get = @{ updates = { Read-PvsUpdates }; boot = { Read-PvsLastBoot }; tcp = { Read-PvsListeners }; udp = { Read-PvsListeners }; smb = { Read-PvsSmbSettings } }
foreach ($name in $get.Keys) {
    $old = $Machine[$name]
    $Machine[$name] = 'refused'; $a = & $get[$name]
    Check ($a.state -eq 'refused' -and $a.why -eq 'AccessDenied') "$name`: a refusal of the management interface is a refusal"
    $Machine[$name] = $null; $a = & $get[$name]
    Check ($a.state -eq 'failed' -and $a.why -eq 'CimException.MetadataError.0x80041010') "$name`: another error keeps its kind and number"
    $Machine[$name] = $old
}
foreach ($try in @($null, 'administrator', 'missing', ''), @($null, 'standard', 'failed', 'NotListed'), @('refused', 'administrator', 'refused', 'AccessDenied'), @('broken', 'administrator', 'failed', 'CimException.MetadataError.0x80041010')) {
    $old = $Machine['task']; $Machine['task'] = $try[0]; $a = @{}; Read-PvsTask -Answers $a -Account $try[1]
    Check ($a['task.present'].state -eq $try[2] -and [string]$a['task.present']['why'] -eq $try[3]) "the task, '$($try[0])' as $($try[1]): $($try[2])"
    $Machine['task'] = $old
}

# 4. The rights on a file.
$path = 'C:\ProgramData\Provaset\facts.json'
$good = $Machine.acl[$path]
function Test-Rule { param($Owner, $Rules) $Machine.acl[$path] = @{ owner = $Owner; rules = $Rules }; $a = Read-PvsGuard -Path $path; return $a.value }
Check (-not (Read-PvsGuard -Path $path).value) 'only administrators may write: safe'
Check (Test-Rule 'S-1-5-21-1-2-3-1001' @()) 'an owner who is a person can change the rights'
foreach ($right in 0x2, 0x4, 0x40, 0x10000, 0x40000, 0x80000, 0x10000000, 0x40000000, 0x1301BF) { Check (Test-Rule 'S-1-5-18' @(, @('Allow', 'S-1-5-32-545', $right))) ('the right 0x{0:X} of ordinary users is seen' -f $right) }
Check (-not (Test-Rule 'S-1-5-18' @(, @('Allow', 'S-1-5-32-545', 0x1200A9)))) 'the right to read is no danger'
Check (-not (Test-Rule 'S-1-5-18' @(, @('Deny', 'S-1-5-32-545', 0x1F01FF)))) 'a rule that forbids is no danger'
$Machine.acl[$path] = $good

# 5. The last look for secrets.
foreach ($text in '"x":"PVS-MARKER-7431"', '-----BEGIN OPENSSH', '"password": "abc"', 'pwd=abc', '$6$abc$def', 'set psksecret ENC abc', 'https://me:word@host', 'me@example.org', 'S-1-5-21-1-2', 'AAAAA-BBBBB-CCCCC-DDDDD-EEEEE', 'C:\\Users') { Check ([bool](Find-PvsSecret -Text $text)) "seen as a secret: $text" }
Check ((ConvertTo-PvsJson @()) -eq '[]' -and (ConvertTo-PvsJson @(, @{ a = 1 })) -eq '[{"a":1}]') 'an empty list and a list with one entry stay lists'
Check ((ConvertTo-PvsJson "a`"b\c`n$([char]0x2028)") -eq '"a\"b\\c\u000a\u2028"') 'text is written safely'

# 6. Ten kinds of errors with the planted word at every place where the machine is touched.
$marker = "PVS-MARKER-7431 erika.mustermann C:\Users\erika.mustermann 10.20.30.40"
$errors = @(
    { throw 'PVS-MARKER-7431 erika.mustermann' }, { throw [System.UnauthorizedAccessException]::new($marker) }, { throw [System.Security.SecurityException]::new($marker) },
    { throw [System.IO.IOException]::new($marker, -2147023779) }, { throw [System.IO.FileNotFoundException]::new($marker, $marker) }, { throw [System.InvalidOperationException]::new($marker, [System.Exception]::new($marker)) },
    { throw [System.Runtime.InteropServices.COMException]::new($marker, -2147467259) }, { throw [Microsoft.Management.Infrastructure.CimException]::new($marker) },
    { throw [System.Management.Automation.ErrorRecord]::new([System.Exception]::new($marker), "PVS-MARKER-7431,$marker", 'ReadError', $marker) }, { Write-Error $marker -ErrorId $marker -ErrorAction Stop })
$places = 'Open-PvsKey', 'Get-PvsFileVersion', 'Test-PvsOpen', 'Get-PvsLines', 'Get-PvsSids', 'Get-PvsAgentRestart', 'Get-CimInstance', 'Get-WinEvent', 'Get-Service', 'Get-NetTCPConnection', 'Get-NetUDPEndpoint', 'Get-SmbServerConfiguration', 'Get-SecureBootUEFI', 'Get-ScheduledTask', 'Get-Acl'
$ids = @((Get-PvsAnswers -Account 'administrator').Keys | Sort-Object)
$wrong = 0
for ($i = 0; $i -lt $errors.Count; $i++) {
    $script:Raise = $errors[$i]
    $a = & {
        foreach ($place in $places) { Set-Item "function:$place" { & $script:Raise } }
        Get-PvsAnswers -Account 'administrator'
    }
    $text = ConvertTo-PvsDocument -Head (New-PvsHead 'x' 'administrator' 'console') -Answers $a
    if ($text -match 'MARKER|mustermann|10\.20\.30' -or (@($a.Keys | Sort-Object) -join ' ') -ne ($ids -join ' ') -or @($a.Keys | Where-Object { $_ -notlike 'run.*' -and $a[$_].state -eq 'ok' }).Count) { $wrong++; "FAIL error $i`: $text" }
}
Check ($wrong -eq 0) "$($errors.Count) kinds of errors at $($places.Count) places: every question has an answer, none is ok, and no text of an error comes out"

# 7. The functions of the recorder that Linux cannot bring to work.
$tree = [System.Management.Automation.Language.Parser]::ParseFile("$windows/Record-Provaset.ps1", [ref]$null, [ref]$null)
$own = @($tree.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) | Where-Object { $_.Name -in 'Hide-PvsName', 'Get-PvsSaveSentence', 'Test-PvsNetworkFolder', 'Save-PvsText', 'Get-PvsNotes', 'Get-PvsRestart', 'Test-PvsNothingNew' })
foreach ($f in $own) { [IO.File]::AppendAllText("$Out/own.ps1", $f.Extent.Text + "`n") }
. "$Out/own.ps1"
function Get-PvsDriveKind { param([string]$Root) return $script:Drive }
$script:Drive = 'Network'; Check (Test-PvsNetworkFolder '/x') 'a letter that stands for a folder of another computer is seen'
$script:Drive = 'Fixed'; Check (-not (Test-PvsNetworkFolder '/x')) 'a drive of this machine is allowed'
foreach ($pair in @(-2147024784, 'disk is full'), @(-2147024857, 'disk is full'), @(-2147024816, 'same name'), @(-2147024713, 'same name'), @(-2147024809, '^$')) {
    try { throw [System.IO.IOException]::new("C:\Users\Erika Mustermann\x", $pair[0]) } catch { $s = Get-PvsSaveSentence $_ }
    Check ($s -match $pair[1] -and $s -notmatch 'Mustermann') ('the error 0x{0:x8} while saving' -f $pair[0])
}
try { throw [System.UnauthorizedAccessException]::new("Access to the path 'C:\Users\Erika Mustermann' is denied.") } catch { $s = Get-PvsSaveSentence $_ }
Check ($s -match 'may not write into the folder' -and $s -notmatch 'Mustermann') 'no right to write'
$keep = $env:COMPUTERNAME, $env:USERNAME
foreach ($try in @('SRV-BERLIN-01', 'erika', 'SRVBERLIN01', 1), @('SRV-BERLIN-01', 'erika', 'xSrvBerlin01y', 1), @('PC', 'erika.muster', 'ErikaMuster', 1), @('SERVER', 'Core', 'ServerStandardCor', 0), @('ab', 'bob', 'Kabob', 0), @('PC', 'bob', 'Bob', 1)) {
    $env:COMPUTERNAME = $try[0]; $env:USERNAME = $try[1]
    $a = [ordered]@{ x = New-PvsAnswer 'ok' $try[2]; y = New-PvsAnswer 'ok' 7 }
    Check ((Hide-PvsName $a) -eq $try[3] -and ($a['x'].state -eq 'failed') -eq [bool]$try[3] -and $a['y'].state -eq 'ok') "the name $($try[0]) or $($try[1]) in $($try[2]): $($try[3])"
}
$env:COMPUTERNAME, $env:USERNAME = $keep
# Ctrl+C in the middle of the save. Stop() is what the console calls for it.
$slow = @($own | Where-Object Name -EQ 'Save-PvsText')[0].Extent.Text.Replace('$stream.Write($bytes, 0, $bytes.Length)', '$stream.Write($bytes, 0, 3); Start-Sleep -Seconds 60')
foreach ($case in 'stopped', 'whole') {
    $code = if ($case -eq 'stopped') { $slow } else { $slow.Replace('Start-Sleep -Seconds 60', '$null = 1') }
    $ps = [powershell]::Create().AddScript("$code`nSave-PvsText -Path '$Out/$case.json' -Text 'abc'")
    $wait = $ps.BeginInvoke()
    for ($i = 0; $i -lt 100 -and -not (Test-Path "$Out/$case.json"); $i++) { Start-Sleep -Milliseconds 100 }
    $was = Test-Path "$Out/$case.json"
    if ($case -eq 'stopped') { $ps.Stop() } else { [void]$ps.EndInvoke($wait) }
    Check ($was -and (Test-Path "$Out/$case.json") -eq ($case -eq 'whole')) "a save that is $case"
}
[IO.File]::WriteAllText("$Out/there.json", 'old')
$failed = $false
try { Save-PvsText -Path "$Out/there.json" -Text 'new' } catch { $failed = $true }
Check ($failed -and [IO.File]::ReadAllText("$Out/there.json") -eq 'old') 'a file that is there is neither changed nor deleted'
foreach ($try in @('W5-before', $false, 'standard', $false, ''), @('W5-before', $true, 'standard', $false, 'already waits'), @('W5-installed', $true, 'standard', $false, ''), @('W5-installed', $false, 'standard', $false, 'No sign says'), @('W5-restarted', $true, 'standard', $false, 'still waits'), @('W5-restarted', $false, 'administrator', $false, ''), @('W1', $false, 'standard', $true, 'neither the answer of an administrator'), @('W1-own-pc', $false, 'standard', $true, '')) {
    foreach ($sign in 'update.reboot_pending', 'update.reboot_required', 'update.agent_restart') {
        $a = @{ 'run.admin_unused' = New-PvsAnswer 'ok' $try[3]; 'update.started_build' = New-PvsAnswer 'ok' '10.0.20348.587'; 'update.rollups' = New-PvsAnswer 'ok' @([ordered]@{ version = '20348.587.1.12' }, [ordered]@{ version = '20348.6016.1.8' }) }
        foreach ($id in 'update.reboot_pending', 'update.reboot_required', 'update.agent_restart') { $a[$id] = New-PvsAnswer 'ok' ($try[1] -and $id -eq $sign) }
        $notes = @(Get-PvsNotes -Answers $a -Account $try[2] -Test $try[0])
        Check ($(if ($try[4]) { $notes.Count -eq 1 -and $notes[0] -match $try[4] } else { $notes.Count -eq 0 })) "the note at $($try[0]), $sign $($try[1]): '$($try[4])'"
    }
}
$a = @{ 'update.reboot_pending' = New-PvsAnswer 'refused' $null 'AccessDenied'; 'update.reboot_required' = New-PvsAnswer 'ok' $false; 'update.agent_restart' = New-PvsAnswer 'ok' $false }
Check ((Get-PvsRestart $a) -eq 'NOT KNOWN (refused)') 'a sign that was refused is no "no"'
$a['run.admin_unused'] = New-PvsAnswer 'ok' $false
$notes = @(Get-PvsNotes -Answers $a -Account 'standard' -Test 'W5-installed')
Check ($notes.Count -eq 1 -and $notes[0] -match 'not known here' -and $notes[0] -notmatch 'No sign says') 'an account that is not told about the restart does not say that there is none'
# Another update waits for the restart, and the monthly one is not installed: the round would be for nothing.
foreach ($try in @('only the old one', '10.0.20348.587', @([ordered]@{ version = '20348.587.1.12' }), 1), @('none', '10.0.20348.587', @(), 1), @('another line', '10.0.20348.587', @([ordered]@{ version = '26100.6016.1.8' }), 1), @('a newer one', '10.0.20348.5870', @([ordered]@{ version = '20348.6016.1.8' }), 0), @('a newer one from after the start', '10.0.20348.5866', @([ordered]@{ version = '20348.5870.1.9'; at = '2026-11-11T02:00:00Z' }, [ordered]@{ version = '20348.6016.1.8'; at = '2026-12-10T08:15:00Z' }), 0), @('only the one that runs, with a kernel that is a little older', '10.0.20348.5866', @([ordered]@{ version = '20348.5870.1.9'; at = '2026-11-11T02:00:00Z' }), 1), @('refused', '10.0.20348.587', $null, 0), @('no start', $null, @(), 0)) {
    $a = @{ 'run.admin_unused' = New-PvsAnswer 'ok' $false; 'update.reboot_pending' = New-PvsAnswer 'ok' $true; 'update.started_build' = New-PvsAnswer 'missing'; 'update.started_at' = New-PvsAnswer 'ok' '2026-11-12T06:00:00Z'; 'update.rollups' = New-PvsAnswer 'refused' $null 'AccessDenied' }
    if ($null -ne $try[1]) { $a['update.started_build'] = New-PvsAnswer 'ok' $try[1] }
    if ($null -ne $try[2]) { $a['update.rollups'] = New-PvsAnswer 'ok' $try[2] }
    $notes = @(Get-PvsNotes -Answers $a -Account 'administrator' -Test 'W5-installed')
    Check ($notes.Count -eq $try[3] -and ($try[3] -eq 0 -or $notes[0] -match 'names no monthly update')) "a restart is waiting, and the store names $($try[0]): $($try[3]) note"
    Check (@(Get-PvsNotes -Answers $a -Account 'administrator' -Test 'W5-restarted').Count -eq 1) "the step after the restart does not ask for it, $($try[0])"
}

# 8. The promise that lets the script run on a private PC: these commands and methods are all there are, none of
# them changes Windows, and one function writes one new file. A new name here needs a person who looks at it.
$reading = 'ForEach-Object', 'Get-Acl', 'Get-CimInstance', 'Get-Location', 'Get-NetTCPConnection', 'Get-NetUDPEndpoint', 'Get-ScheduledTask', 'Get-SecureBootUEFI', 'Get-Service', 'Get-SmbServerConfiguration', 'Get-WinEvent', 'Join-Path', 'New-Object', 'Read-Host', 'Set-StrictMode', 'Sort-Object', 'Test-Path', 'Where-Object', 'Write-Host'
$harmless = 'Add', 'Append', 'Close', 'Contains', 'ContainsKey', 'EndsWith', 'Equals', 'FromFileTimeUtc', 'GetAccessRules', 'GetAttribute', 'GetBytes', 'GetCurrent', 'GetElementsByTagName', 'GetFolderPath', 'GetOwner', 'GetPathRoot', 'GetString', 'GetSubKeyNames', 'GetType', 'GetUnresolvedProviderPathFromPSPath', 'GetValue', 'GetVersionInfo', 'Insert', 'IsInRole', 'IsLoopback', 'Open', 'OpenBaseKey', 'OpenSubKey', 'Parse', 'ReadAllLines', 'ShouldProcess', 'Split', 'StartsWith', 'ToArray', 'ToCharArray', 'ToInt64', 'ToLowerInvariant', 'ToString', 'ToUniversalTime', 'ToXml', 'Trim', 'TryParse', 'TryParseExact'
function Find-Danger {
    param($Tree)
    $functions = @($Tree.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true))
    $save = @($functions | Where-Object Name -EQ 'Save-PvsText')[0].Extent
    foreach ($n in $Tree.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)) {
        $name = $n.GetCommandName()
        if (-not $name) { if ($n.Extent.Text -notmatch '^& \$Tell ''[^'']*''$') { "calls $($n.Extent.Text)" } }
        elseif ($name -notin $functions.Name -and $name -notin $reading) { "the command $name" }
        elseif ($name -eq 'New-Object' -and $n.Extent.Text -match 'ComObject' -and $n.Extent.Text -ne "New-Object -ComObject 'Microsoft.Update.SystemInfo'") { $n.Extent.Text }
        elseif ($name -eq 'New-Object' -and $n.Extent.Text -match 'Stream|Writer|Process|Net\.|Client' -and $n.Extent.StartOffset -notin $save.StartOffset..$save.EndOffset) { $n.Extent.Text }
    }
    foreach ($n in $Tree.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] }, $true)) {
        $name = $n.Member.Extent.Text
        if ($name -in 'Write', 'Delete' -and $n.Extent.StartOffset -in $save.StartOffset..$save.EndOffset) { continue }
        if ($name -notin $harmless) { "the method $name" }
        elseif ($name -eq 'Open' -and $n.Extent.Text -notmatch 'FileMode\]::Open, \[System\.IO\.FileAccess\]::Read,') { $n.Extent.Text }
        elseif ($name -eq 'OpenSubKey' -and $n.Extent.Text -notmatch ', \$false\)$') { $n.Extent.Text }
    }
    foreach ($n in $Tree.FindAll({ param($n) $n -is [System.Management.Automation.Language.FileRedirectionAst] }, $true)) { $n.Extent.Text }
}
$found = @(Find-Danger $tree)
Check ($found.Count -eq 0) "the recorder has only commands that read, and one place that writes: $found"
$text = [IO.File]::ReadAllText("$windows/Record-Provaset.ps1")
foreach ($evil in 'Set-ItemProperty HKLM:\x y 1', 'Restart-Computer', 'Invoke-Expression $x', '& $x', '[IO.File]::Delete($x)', '[IO.File]::WriteAllText($x, 1)', '(New-Object -ComObject WScript.Shell).Run(1)', '(New-Object System.Net.WebClient).DownloadString($x)', '$key.SetValue(1, 2)', '$root.OpenSubKey($Path, $true)', "'x' > C:\x") {
    $changed = [System.Management.Automation.Language.Parser]::ParseInput("$text`n$evil`n", [ref]$null, [ref]$null)
    Check (@(Find-Danger $changed).Count -gt 0) "this would be found: $evil"
}

# 9. Static check against what the PowerShell of four versions of Windows knows.
if (Test-Path /mod/PSScriptAnalyzer) {
    Import-Module /mod/PSScriptAnalyzer/PSScriptAnalyzer.psd1
    $profiles = 'win-8_x64_10.0.14393.0_5.1.14393.2791_x64_4.0.30319.42000_framework', 'win-8_x64_10.0.17763.0_5.1.17763.316_x64_4.0.30319.42000_framework', 'win-48_x64_10.0.17763.0_5.1.17763.316_x64_4.0.30319.42000_framework', 'win-8_x64_6.3.9600.0_4.0_x64_4.0.30319.42000_framework'
    $compat = @{
        IncludeRules = @('PSUseCompatibleCommands', 'PSUseCompatibleSyntax', 'PSUseCompatibleTypes')
        Rules        = @{ PSUseCompatibleCommands = @{ Enable = $true; TargetProfiles = $profiles }; PSUseCompatibleSyntax = @{ Enable = $true; TargetVersions = @('4.0', '5.1') }; PSUseCompatibleTypes = @{ Enable = $true; TargetProfiles = $profiles } }
    }
    foreach ($name in 'Read-ProvasetFacts', 'Record-Provaset') {
        $found = @(Invoke-ScriptAnalyzer -Path "$windows/$name.ps1" -Settings $compat)
        $found | ForEach-Object { "     line $($_.Line) $($_.RuleName): $($_.Message)" }
        Check ($found.Count -eq 0) "$name`: nothing that PowerShell 4.0 or 5.1 does not know"
        $found = @(Invoke-ScriptAnalyzer -Path "$windows/$name.ps1" -Severity Error, Warning -ExcludeRule PSAvoidUsingWriteHost, PSUseSingularNouns, PSUseShouldProcessForStateChangingFunctions)
        $found | ForEach-Object { "     line $($_.Line) $($_.RuleName): $($_.Message)" }
        Check ($found.Count -eq 0) "$name`: no warning of the analyzer"
    }
    # The check itself has to work: a script with mistakes is found out.
    [IO.File]::WriteAllText("$Out/wrong.ps1", "Get-Uptime`n`$a = `$null ?? 1`n")
    Check (@(Invoke-ScriptAnalyzer -Path "$Out/wrong.ps1" -Settings $compat).Count -ge 2) 'the static check finds planted mistakes'
}
else { 'SKIP the static check: PSScriptAnalyzer is not at /mod/PSScriptAnalyzer' }
"$script:bad failed"
exit [int]($script:bad -gt 0)
