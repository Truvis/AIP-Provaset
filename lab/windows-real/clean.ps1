# Makes the machine of GitHub more like a new Windows: without an SSH server and what it left.
. "$PSScriptRoot\common.ps1"
Part 'Take the SSH server of the image away' {
    if (Get-Service sshd -ErrorAction SilentlyContinue) { Stop-Service sshd -Force }
    $c = Get-WindowsCapability -Online -Name 'OpenSSH.Server*'; "$($c.Name) $($c.State)"
    if ($c.State -eq 'Installed') { Remove-WindowsCapability -Online -Name $c.Name | Format-List }
    Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Remove-Item -Recurse -Force C:\ProgramData\ssh -ErrorAction SilentlyContinue
    Remove-Item -Recurse -Force HKLM:\SOFTWARE\OpenSSH -ErrorAction SilentlyContinue
    Get-LocalGroup | Where-Object Name -like 'OpenSSH*' | Format-Table Name, SID
    "left: $(Test-Path C:\ProgramData\ssh) $(Test-Path HKLM:\SOFTWARE\OpenSSH) $(Get-Service sshd -ErrorAction SilentlyContinue)"
}
exit 0
