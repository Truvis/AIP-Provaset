# The document of the machine beside what Windows says by other ways.
. "$PSScriptRoot\common.ps1"
$address = Get-OwnAddress
$key = New-Keys
function Use-Script { param([string]$More, [string]$Answer = 'yes') Start-Owner "powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File '$Script' $More" $Answer | Out-Null }
Part '1. Set up, log in twice, and read again' {
    [void](New-Item -ItemType Directory -Force $S); Copy-Item "$Given\windows\Prepare-ProvasetTarget.ps1" $S
    Use-Script "-Key '$key' -From $address"; Check ($Code -eq 0) "the set-up ($Code)"
    [void](Set-HostKey $address); [void](Read-Machine $address '')
    Stop-Service sshd; Start-Service sshd
    Remove-Item C:\ProgramData\Provaset\facts.json; $t = [Diagnostics.Stopwatch]::StartNew(); Start-ScheduledTask -TaskPath \Provaset\ -TaskName Facts
    for ($i = 0; $i -lt 200 -and -not (Test-Path C:\ProgramData\Provaset\facts.json); $i++) { Start-Sleep 1 }
    "the task took $('{0:N0}' -f $t.Elapsed.TotalSeconds) s"
    Copy-Item C:\ProgramData\Provaset\facts.json "$Out\document.json"
    $script:Doc = Get-Content C:\ProgramData\Provaset\facts.json -Raw | ConvertFrom-Json
    Say '::endgroup::'; Say '::group::THE DOCUMENT'; Get-Content C:\ProgramData\Provaset\facts.json; Say '::endgroup::'; Say '::group::more'
}
function Get-Answer { param([string]$Id) return $Doc.answers.$Id }
Part '2. How many questions were answered' {
    $all = @($Doc.answers.PSObject.Properties)
    $all | Group-Object { $_.Value.state } | ForEach-Object { Say "COUNT $($_.Name): $($_.Count) of $($all.Count)" }
    $all | Where-Object { $_.Value.state -notin 'ok', 'missing' } | ForEach-Object { Say "NOT ANSWERED $($_.Name): $($_.Value.state) $($_.Value.why)" }
}
Part '3. The build' {
    $v = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $ours = "$((Get-Answer 'os.major').value).$((Get-Answer 'os.minor').value).$((Get-Answer 'os.build').value).$((Get-Answer 'os.ubr').value)"
    $ver = (Native 'cmd.exe' @('/c', 'ver')) -join ' '; "ours: $ours; ver: $ver; registry: $($v.CurrentBuild).$($v.UBR) $($v.DisplayVersion) $($v.EditionID)"
    Check ($ver -match [regex]::Escape($ours)) "the build is the one of the command ver: $ours"
    "file of the kernel: $((Get-Item "$env:SystemRoot\System32\ntoskrnl.exe").VersionInfo.ProductVersion), ours: $((Get-Answer 'update.kernel_file').value); started: $((Get-Answer 'update.started_build').value)"
    "last start, ours: $((Get-Answer 'update.last_boot').value), Windows: $((Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('s'))"
}
Part '4. Updates' {
    'ours:'; (Get-Answer 'update.kb') | ConvertTo-Json -Depth 6 -Compress; (Get-Answer 'update.rollups') | ConvertTo-Json -Depth 6 -Compress; (Get-Answer 'update.lcu_version') | ConvertTo-Json -Compress
    'Get-HotFix:'; Get-HotFix | Format-Table HotFixID, Description, InstalledOn -AutoSize
    'dism:'; Native 'dism.exe' @('/online', '/get-packages', '/format:table') | Where-Object { $_ -match 'Rollup|Package_for_KB|ServicingStack' }
    $a = @((Get-Answer 'update.kb').value | ForEach-Object { $_.id } | Sort-Object -Unique); $b = @(Get-HotFix | ForEach-Object HotFixID | Sort-Object -Unique)
    Check (@($b | Where-Object { $a -notcontains $_ }).Count -eq 0) "every update that Get-HotFix names is in the document: $b and $a"
}
Part '5. Open ports' {
    $ours = @((Get-Answer 'net.listeners').value | ForEach-Object { "$($_.proto) $($_.address) $($_.port)" } | Sort-Object -Unique)
    $n = @(Native 'netstat.exe' @('-ano') | ForEach-Object { if ($_ -match '^\s+(TCP)\s+(\S+):(\d+)\s+\S+\s+LISTENING') { "tcp $($Matches[2].Trim('[', ']')) $($Matches[3])" } } | Sort-Object -Unique)
    $d = @(Compare-Object $n @($ours | Where-Object { $_ -like 'tcp *' }) | Where-Object { $_.InputObject -notmatch ' (4915[2-9]|491[6-9]\d|49[2-9]\d\d|[5-6]\d{4})$' }); $d | Format-Table
    Check ($d.Count -eq 0) "the same listening ports as netstat, $($n.Count) of them"
}
Part '6. Programs' {
    'ours:'; foreach ($p in $Doc.answers.PSObject.Properties | Where-Object { $_.Name -like 'programs.*' -and $_.Value.state -ne 'missing' }) { "  $($p.Name): $($p.Value | ConvertTo-Json -Depth 8 -Compress)" }
    'the lists of Windows:'
    foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*') { Get-ItemProperty $k -ErrorAction SilentlyContinue | Where-Object DisplayName | ForEach-Object { "  $($_.DisplayName) | $($_.DisplayVersion)" } | Sort-Object -Unique }
    '.NET:'; Native 'dotnet.exe' @('--list-runtimes'); Get-ChildItem 'C:\Program Files\dotnet\shared\Microsoft.NETCore.App', 'C:\Program Files\dotnet\shared\Microsoft.AspNetCore.App' -ErrorAction SilentlyContinue | ForEach-Object Name
    '7-Zip:'; Native "$env:ProgramFiles\7-Zip\7z.exe" @() | Select-Object -First 3
    'people:'; Get-CimInstance Win32_UserProfile | Where-Object { -not $_.Special } | ForEach-Object { "  $($_.LocalPath) loaded: $($_.Loaded)" }
}
Part '7. Protection' { Get-MpComputerStatus | Format-List AMServiceEnabled, AMProductVersion, AMEngineVersion, AntispywareEnabled, RealTimeProtectionEnabled, AntivirusSignatureVersion, NISEnabled; Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents 15 -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Id) $(($_.Message -split "`n")[0])" } }
Part '8. The recorder beside it' {
    Copy-Item "$Given\windows\Record-Provaset.ps1" $S
    Start-Owner "powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File '$S\Record-Provaset.ps1' -Test W4 -Folder $Out -Yes" | Out-Null; $Said | Select-Object -Last 25
}
Part '9. Take it back' { Use-Script '-Undo'; Check ($Code -eq 0) "-Undo ($Code)"; $Said | Select-Object -Last 8 }
Say "$Bad wrong"
exit $(if ($Bad) { 1 } else { 0 })
