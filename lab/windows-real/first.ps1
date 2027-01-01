# The first run, as a person does it with docs/WINDOWS_SSH.md, and what only a real Windows can answer.
. "$PSScriptRoot\common.ps1"
$address = Get-OwnAddress

Part '0. What this machine is' {
    Get-CimInstance Win32_OperatingSystem | Format-List Caption, Version, OSArchitecture, ProductType, MUILanguages, InstallDate
    "user: $(whoami), administrator: $(([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))"
    "PowerShell $($PSVersionTable.PSVersion), $($ExecutionContext.SessionState.LanguageMode)"
    "PSModulePath: $env:PSModulePath"
    "EnableLUA: $((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System').EnableLUA)"
    "own address: $address"
    Get-NetIPAddress | Format-Table InterfaceAlias, IPAddress, AddressState -AutoSize
    Get-WindowsCapability -Online -Name 'OpenSSH*' | Format-Table Name, State
    Get-Service sshd, ssh-agent -ErrorAction SilentlyContinue | Format-Table Name, Status, StartType
    "ProgramData\ssh is there: $(Test-Path C:\ProgramData\ssh)"; Get-ChildItem C:\ProgramData\ssh -Force -ErrorAction SilentlyContinue | Format-Table Name, Length
    Get-ChildItem "$env:SystemRoot\System32\OpenSSH" -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Name) $($_.VersionInfo.ProductVersion)" }
    Get-NetFirewallProfile -PolicyStore ActiveStore | Format-Table Name, Enabled, DefaultInboundAction, AllowInboundRules, AllowLocalFirewallRules
    Get-MpComputerStatus -ErrorAction SilentlyContinue | Format-List AMServiceEnabled, RealTimeProtectionEnabled, AntivirusSignatureLastUpdated
    Native 'wsl.exe' @('--status') | Select-Object -First 8
    Get-Command docker.exe -ErrorAction SilentlyContinue | ForEach-Object Source
    foreach ($p in 'C:\', 'C:\ProgramData', 'C:\Program Files') { Native 'icacls.exe' @($p) }
    'owner of a file that this window makes:'; Set-Content "$Work\mine.txt" 'x'; (Get-Acl "$Work\mine.txt").Owner
    Get-ExecutionPolicy -List | Format-Table
}

$key = New-Keys
Part '1. Step 4 of the page: the file gets to its place' {
    # As a browser brings it: into the downloads, with the mark of the internet
    if (-not (Test-Path "$HOME\Downloads")) { [void](New-Item -ItemType Directory "$HOME\Downloads") }
    Copy-Item "$Given\windows\Prepare-ProvasetTarget.ps1" "$HOME\Downloads\"
    Set-Content "$HOME\Downloads\Prepare-ProvasetTarget.ps1" -Stream Zone.Identifier "[ZoneTransfer]`r`nZoneId=3"
    $script:Lines = Get-PageLines 0 $key $address
    Check ($Lines.Count -eq 4) 'the page has four lines to paste'
    Start-Owner $Lines[0]; Start-Owner $Lines[1]
    Check ("$Said" -eq 'True') 'the second line says True'
    Start-Owner "$($Lines[3]) -WhatIf"
    Check ($Code -ne 0) "without the third line Windows refuses the file, as it should (exit $Code)"
    Start-Owner $Lines[2]
    Copy-Item "$Lab\Save-MachineState.ps1" $S
}
Part '2. The machine before' { Save-State 'before'; Get-Content "$S\state-before.txt" | Where-Object { $_ -match 'machine:|licence:|openssh|sshd|provaset|open port \S+ 22,|^group |NOT READ' } }
Part '3. Only look: -WhatIf' {
    Start-Owner "$($Lines[3]) -WhatIf"
    Check ($Code -eq 0 -and "$Said" -match 'With -WhatIf nothing is changed') '-WhatIf shows the list and ends with 0'
}
Part '4. A person who says no' { Start-Owner $Lines[3] 'no'; Check ($Code -eq 1 -and "$Said" -match 'Nothing was changed') 'no is no' }
Part '5. The set-up' {
    Start-Owner $Lines[3] 'yes'
    $script:SetUp = $Said
    Check ($Code -eq 0 -and "$Said" -match 'Done\. The scanner can read this machine now') "the set-up ends with Done (exit $Code)"
    Check (@($Said -match '^  BAD').Count -eq 0) 'no line with BAD'
}
Part '6. What the set-up has changed' { Save-State 'setup' 'before' }
Part '7. What lies there, as Windows itself says it' {
    Get-Content C:\ProgramData\ssh\sshd_config -ErrorAction SilentlyContinue
    foreach ($p in 'C:\ProgramData\ssh', 'C:\ProgramData\ssh\sshd_config', 'C:\ProgramData\ssh\provaset_authorized_keys', 'C:\ProgramData\Provaset', 'C:\ProgramData\Provaset\facts.json', 'C:\Program Files\Provaset', 'C:\Program Files\Provaset\Save-ProvasetFacts.ps1') { Native 'icacls.exe' @($p); "   owner: $((Get-Acl $p -ErrorAction SilentlyContinue).Owner)" }
    Native 'net.exe' @('user', 'provaset')
    Native 'schtasks.exe' @('/query', '/tn', '\Provaset\Facts', '/xml')
    Native 'schtasks.exe' @('/query', '/tn', '\Provaset\Facts', '/v', '/fo', 'list')
    Native 'sc.exe' @('qc', 'sshd')
    Get-NetFirewallRule -Name 'Provaset-SSH-In', 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue | Format-Table Name, Enabled, Profile, Action
}
Part '8. -Check' { Start-Owner "powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File '$Script' -Check"; Check ($Code -eq 0 -and "$Said" -match 'Everything is right') "-Check is content (exit $Code)" }
Part '9. The scanner logs in' {
    $print = Set-HostKey $address
    Check ($print -and "$SetUp" -match [regex]::Escape($print)) "the host key that the network shows is the one that the script printed: $print"
    $r = Read-Machine $address
    Show $r 6
    Check ($r.Code -eq 0) "provaset facts over the SSH server of Windows (first login: $('{0:N1}' -f $r.Seconds) s)"
    $r = Read-Machine $address; Check ($r.Code -eq 0) "the second login: $('{0:N1}' -f $r.Seconds) s"
    Get-Content "$Out\facts.json" | Select-Object -First 60
    $r = Timed $Exe "scan --target ssh+windows://provaset@$address --ssh-key $Work\key --known-hosts $Work\known_hosts --content $Given\content --allow-unsigned --format table" 120
    Show $r 60
}
Part '10. The sshd log' { Get-WinEvent -LogName 'OpenSSH/Operational' -MaxEvents 25 -ErrorAction SilentlyContinue | ForEach-Object { "$($_.TimeCreated.ToString('HH:mm:ss')) $($_.Message -replace '\s+', ' ')" } }
Part '11. Take it back' {
    Start-Owner "$(Get-PageLines 1 $key $address)" 'yes'
    Check ($Code -eq 0 -and "$Said" -match 'Done\. The scanner can no longer log in') "-Undo ends with Done (exit $Code)"
}
Part '12. The machine after' { Save-State 'after' 'before' }
Say "$Bad wrong"
exit $(if ($Bad) { 1 } else { 0 })
