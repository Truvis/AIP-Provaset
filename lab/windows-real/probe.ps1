# What the SSH server and the rules of a real Windows want. Nothing here is a promise of the product: it is how we learn.
. "$PSScriptRoot\common.ps1"
$address = Get-OwnAddress
$key = New-Keys
$config = 'C:\ProgramData\ssh\sshd_config'; $keys = 'C:\ProgramData\ssh\provaset_authorized_keys'
function Use-Script { param([string]$More, [string]$Answer = 'yes') Start-Owner "powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File '$Script' $More" $Answer }
function Set-Sddl { param([string]$Path, [string]$Sddl) $s = New-Object System.Security.AccessControl.FileSecurity; $s.SetSecurityDescriptorSddlForm($Sddl, [System.Security.AccessControl.AccessControlSections]'Owner, Group, Access'); [IO.File]::SetAccessControl($Path, $s) }
function Set-Right {
    # One right of a user, as a company sets it
    param([string]$Right, [string]$Who)
    [IO.File]::WriteAllText("$Work\right.inf", "[Unicode]`r`nUnicode=yes`r`n[Version]`r`nsignature=`"`$CHICAGO`$`"`r`nRevision=1`r`n[Privilege Rights]`r`n$Right = $Who`r`n", [Text.Encoding]::Unicode)
    Native 'secedit.exe' @('/configure', '/db', "$Work\right.sdb", '/cfg', "$Work\right.inf", '/areas', 'USER_RIGHTS') | Select-Object -Last 2
    Native 'secedit.exe' @('/export', '/areas', 'USER_RIGHTS', '/cfg', "$Work\now.inf") | Out-Null
    Get-Content "$Work\now.inf" | Where-Object { $_ -match 'NetworkLogonRight' }
}
Part '1. Set up' {
    [void](New-Item -ItemType Directory -Force $S); Copy-Item "$Given\windows\Prepare-ProvasetTarget.ps1" $S
    Use-Script "-Key '$key' -From $address"; Check ($Code -eq 0) "the set-up ($Code)"
    "host key: $(Set-HostKey $address)"
    $r = Try-Ssh "provaset@$address whoami"; Show $r
}
Part '2. Which rights of the list of keys the SSH server accepts' {
    $was = [IO.File]::ReadAllText($config)
    [IO.File]::WriteAllText($config, "SyslogFacility LOCAL0`r`nLogLevel DEBUG3`r`n$was"); Restart-Service sshd; Start-Sleep 1
    $me = ([Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
    $them = (Get-LocalUser provaset).SID.Value
    foreach ($v in @('SYSTEM and administrators', 'O:BAG:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)'), @('and everybody may read', 'O:BAG:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;AU)'), @('everybody may read stands first', 'O:BAG:BAD:PAI(A;;0x1200a9;;;AU)(A;;FA;;;SY)(A;;FA;;;BA)'), @('the scan account may read', "O:BAG:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;$them)"), @('one administrator by name', "O:BAG:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;$me)"), @('it belongs to one administrator', "O:${me}G:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)"), @('SYSTEM and administrators again', 'O:BAG:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)')) {
        Set-Sddl $keys $v[1]
        Remove-Item C:\ProgramData\ssh\logs\sshd.log -ErrorAction SilentlyContinue
        $r = Try-Ssh "provaset@$address whoami"
        Say "LEARNED $($v[0]): $(if ($r.Out -match 'REFUSED') { 'the key opens' } else { 'the key is refused' }). Now: $((Get-Acl $keys).Sddl)"
        Get-Content C:\ProgramData\ssh\logs\sshd.log -ErrorAction SilentlyContinue | Where-Object { $_ -match 'refused|ermission|owner|provaset_authorized' } | Select-Object -First 8 | ForEach-Object { "   $_" }
    }
    [IO.File]::WriteAllText($config, $was); Restart-Service sshd
}
Part '3. The account: what Windows says about its password' {
    Get-CimInstance Win32_UserAccount -Filter "LocalAccount=TRUE AND Name='provaset'" | Format-List Name, PasswordRequired, PasswordChangeable, PasswordExpires, Disabled
    try { Get-CimInstance Win32_UserAccount -Filter "LocalAccount=TRUE AND Name='provaset'" | Set-CimInstance -Property @{ PasswordRequired = $true }; 'PasswordRequired was set' } catch { "not set: $($_.Exception.Message)" }
    Native 'net.exe' @('user', 'provaset') | Where-Object { $_ -match 'assword' }
    $r = Try-Ssh "provaset@$address whoami"; "the key still opens: $($r.Out.Trim())"
}
Part '4. Somebody removes the login over the network from local accounts' {
    Use-Script '-Undo'; Check ($Code -eq 0) "-Undo ($Code)"
    foreach ($v in @('SeNetworkLogonRight', '*S-1-5-32-544'), @('SeDenyNetworkLogonRight', '*S-1-5-113')) {
        Set-Right $v[0] $v[1]
        Use-Script "-Key '$key' -From $address"
        Check ($Code -eq 2 -and "$Said" -match 'sign in over the network') "$($v[0]) = $($v[1]): the set-up says so ($Code)"
        if ($Code -eq 0) { [void](Set-HostKey $address); $r = Try-Ssh "provaset@$address whoami"; Show $r }
        Use-Script '-Undo'; Check ($Code -eq 0) "-Undo ($Code)"
        Set-Right 'SeNetworkLogonRight' '*S-1-1-0,*S-1-5-32-544,*S-1-5-32-545,*S-1-5-32-551'; Set-Right 'SeDenyNetworkLogonRight' ''
    }
}
Part '5. A Windows in German, as far as it goes' {
    Rename-LocalGroup -SID S-1-5-32-544 -NewName Administratoren; Rename-LocalGroup -SID S-1-5-32-545 -NewName Benutzer
    Set-Culture de-DE
    Get-LocalGroup | Where-Object { [string]$_.SID -in 'S-1-5-32-544', 'S-1-5-32-545' } | Format-Table Name, SID
    Native 'icacls.exe' @('C:\ProgramData')
    Use-Script "-Key '$key' -From $address"; Check ($Code -eq 0) "the set-up where the groups have German names ($Code)"
    [void](Set-HostKey $address); $r = Read-Machine $address ''; Check ($r.Code -eq 0) "the scanner reads it: $($r.Err.Trim())"
    Use-Script '-Undo'; Check ($Code -eq 0) "-Undo ($Code)"
    Rename-LocalGroup -SID S-1-5-32-544 -NewName Administrators; Rename-LocalGroup -SID S-1-5-32-545 -NewName Users
}
Say "$Bad wrong"
exit $(if ($Bad) { 1 } else { 0 })
