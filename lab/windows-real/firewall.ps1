# The scanner on another machine: a Windows container has an address of its own, and its packets come in through the
# firewall of the host. So here the rule for the address of the scanner is tried, and not only the SSH server.
. "$PSScriptRoot\common.ps1"
$address = Get-OwnAddress
$key = New-Keys
$image = if ([Environment]::OSVersion.Version.Build -ge 26100) { 'mcr.microsoft.com/windows/nanoserver:ltsc2025' } else { 'mcr.microsoft.com/windows/nanoserver:ltsc2022' }
function Use-Script { param([string]$More, [string]$Answer = 'yes') Start-Owner "powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File '$Script' $More" $Answer }
function From-Container {
    param([string]$Ip, [string]$Command, [int]$Seconds = 150)
    return Timed 'docker.exe' "run --rm --network nat --ip $Ip -v C:\given\bin:C:\bin -v C:\labkeys:C:\k $image $Command" $Seconds
}
Part '1. Two other machines' {
    if ((Get-Service docker).Status -ne 'Running') { Start-Service docker; Start-Sleep 10 }
    Native 'docker.exe' @('pull', $image) | Select-Object -Last 2
    $gate = Get-NetIPAddress -AddressFamily IPv4 -InterfaceAlias 'vEthernet (nat)'; "the host in the network of the containers: $($gate.IPAddress)/$($gate.PrefixLength)"
    Get-NetConnectionProfile | Format-Table InterfaceAlias, NetworkCategory
    $script:inside = $gate.IPAddress; [void](New-Item -ItemType Directory -Force C:\labkeys)
    $base = $gate.IPAddress -split '\.'; $script:one = "$($base[0]).$($base[1]).$($base[2]).101"; $script:two = "$($base[0]).$($base[1]).$($base[2]).102"
    $r = From-Container $one 'cmd /c ipconfig'; Show $r 20
    Check ($r.Out -match [regex]::Escape($one)) "a container has the address $one"
}
# The container asks the address of the host in its own network. To the other address of the host Windows would change its sender.
$scan = "C:\bin\provaset.exe facts --target ssh+windows://provaset@$inside --ssh-key C:\k\key --known-hosts C:\k\known_hosts"
Part '2. Set up for the host alone: the container must not even reach the port' {
    [void](New-Item -ItemType Directory -Force $S); Copy-Item "$Given\windows\Prepare-ProvasetTarget.ps1" $S
    Get-NetFirewallRule -Name OpenSSH-Server-In-TCP -ErrorAction SilentlyContinue | Format-Table Name, Enabled
    Use-Script "-Key '$key' -From $address"; Check ($Code -eq 0) "the set-up ($Code)"
    "host key: $(Set-HostKey $address)"
    # The account of the container is another one, so it gets a copy that it may read
    [IO.File]::WriteAllText('C:\labkeys\key', [IO.File]::ReadAllText("$Work\key")); [IO.File]::WriteAllText('C:\labkeys\known_hosts', [IO.File]::ReadAllText("$Work\known_hosts").Replace($address, $inside))
    Native 'icacls.exe' @('C:\labkeys', '/grant', '*S-1-1-0:(OI)(CI)R', '/T') | Select-Object -Last 1
    Get-NetFirewallRule -Name OpenSSH-Server-In-TCP -ErrorAction SilentlyContinue | Format-Table Name, Enabled
    $r = From-Container $one $scan; Show $r 4; Check ($r.Code -ne 0 -and $r.Out -notmatch '"os"') 'from an address that is not behind -From'
    Say "LEARNED from another address: $($r.Err.Trim() -replace '\s+', ' ')"
}
Part '3. Set up for the first container' {
    Use-Script "-Key '$key' -From $one"; Check ($Code -eq 0) "a second run ($Code)"
    $r = From-Container $one $scan; Show $r 4; Check ($r.Code -eq 0 -and $r.Out -match '"pretty_name"') "the scanner on another machine, through the firewall: $('{0:N0}' -f $r.Seconds) s with the start of the container"
    $r = From-Container $two $scan; Show $r 4; Check ($r.Code -ne 0 -and $r.Out -notmatch '"os"') 'the same key from the second container'
    Say "LEARNED the second container: $($r.Err.Trim() -replace '\s+', ' ')"
    Use-Script '-Check' ''; Check ($Code -eq 0) "-Check ($Code)"
}
Part '4. Another rule opens the port' {
    [void](New-NetFirewallRule -Name 'lab-door' -DisplayName 'A door of somebody' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 20-25)
    Use-Script '-Check' ''; Check ($Code -eq 0 -and "$Said" -match 'Another rule of the firewall opens port 22 too.*A door of somebody') '-Check names it'
    $r = From-Container $two $scan; Show $r 4; Check ($r.Code -ne 0 -and $r.Err -match 'authenticat') "the second container reaches the server now, and the key does not open it: $($r.Err.Trim() -replace '\s+', ' ')"
    Set-NetFirewallProfile -Name Private -Enabled False
    Use-Script '-Check' ''; Check ("$Said" -match 'The firewall is OFF for networks of the kind: Private') '-Check says that the firewall is off'
    Set-NetFirewallProfile -Name Private -Enabled True; Remove-NetFirewallRule -Name 'lab-door'
}
Part '5. Take it back' { Use-Script '-Undo'; Check ($Code -eq 0) "-Undo ($Code)" }
Say "$Bad wrong"
exit $(if ($Bad) { 1 } else { 0 })
