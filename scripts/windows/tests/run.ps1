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
    foreach ($word in 'MARKER', 'mustermann', 'EXAMPLECORP', 'PVS-HOST', '10.20.30.40', '1c2b', 'S-1-5-21') { Check (-not $all.Contains($word)) "$m`: no '$word' on the screen or in the file" }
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
$r = Start-Script 'Record-Provaset' $m @('-Folder', "$dir/none", '-Yes')
Check ($r.Code -eq 2 -and $r.Text -match 'WROTE NOTHING' -and $r.Text -match 'does not exist') 'a folder that does not exist is explained'
Check (@(Get-ChildItem $dir).Count -eq 0) 'none of this left a file'
[void](Start-Script 'Record-Provaset' $m @('-Test', 'W5-before', '-Folder', $dir, '-Yes'))
$first = Get-FileHash "$dir/provaset-facts-W5-before-administrator.json"
[void](Start-Script 'Record-Provaset' $m @('-Test', 'W5-before', '-Folder', $dir, '-Yes'))
Check ((Get-FileHash $first.Path).Hash -eq $first.Hash -and (Test-Path "$dir/provaset-facts-W5-before-administrator-2.json")) 'an older file is never touched'
$r = Start-Script 'Record-Provaset' $m @('-Test', 'W9')
Check ($r.Code -ne 0) 'an unknown test is refused'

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
        if ($form -eq 'number or text' -and $try[0] -eq 'cut off' -or $id -eq 'os.edition' -and $try[0] -eq 'cut off') { $want = 'ok' } # it is a number or a word there
        if ($a.state -ne $want -or $a.state -ne 'ok' -and $a.Contains('value')) { $wrong++; "FAIL $id $($try[0]): $($a.state), want $want" }
    }
    $Machine.registry[$path] = $old
    $Machine.refused_keys = @()
}
Check ($wrong -eq 0) "missing, refused and unusable stay apart for $($PvsValues.Count) values"
Check ((ConvertTo-PvsForm -Value (-1) -Form 'number').value -eq 4294967295) 'a number of the registry has no sign'
Check ((ConvertTo-PvsForm -Value 0 -Form 'opposite').value -eq 1 -and (ConvertTo-PvsForm -Value 1 -Form 'opposite').value -eq 0) 'the opposite of a setting'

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

# 6. Static check against what the PowerShell of four versions of Windows knows.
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
