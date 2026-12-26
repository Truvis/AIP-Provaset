# Who may change an open file, on Linux, in the form of FileStream.GetAccessControl of Windows. Loaded in the place of the one
# line of Send-ProvasetFacts.ps1 that asks Windows (target_server.sh). root stands for SYSTEM.
function Get-PvoRights {
    param($Stream)
    $owner, $mode = (& stat -c '%u %a' $Stream.Name) -split ' '
    $acl = [pscustomobject]@{ Owned = $(if ($owner -eq '0') { 'S-1-5-18' } else { "S-1-5-21-1-2-3-$owner" }); Mode = [Convert]::ToInt32($mode, 8) }
    $acl | Add-Member ScriptMethod GetOwner { param($Kind) [pscustomobject]@{ Value = $this.Owned } }
    $acl | Add-Member ScriptMethod GetAccessRules {
        param($Explicit, $Inherited, $Kind)
        [pscustomobject]@{ AccessControlType = 'Allow'; IdentityReference = [pscustomobject]@{ Value = 'S-1-5-18' }; FileSystemRights = 0x1F01FF }
        [pscustomobject]@{ AccessControlType = 'Allow'; IdentityReference = [pscustomobject]@{ Value = 'S-1-5-32-545' }; FileSystemRights = $(if ($this.Mode -band 2) { 0x1301BF } else { 0x1200A9 }) }
    }
    return $acl
}
