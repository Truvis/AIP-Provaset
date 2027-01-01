<#
.SYNOPSIS
Prints the facts about this Windows machine that its task has written. This is all that the account of the
scanner can do here.

.DESCRIPTION
The SSH server of Windows starts this program for the account "provaset", whatever that account asks for
(ForceCommand in sshd_config). It takes no parameters. It reads two files and writes nothing.

From outside it takes one word, the question of the scanner: "facts-" and 32 signs. It compares the word
with this form and prints the 32 signs around the document, so that the scanner knows that the answer was
made for its question. Nothing else is done with the word. Without it the program prints that it refuses.

Before it reads the facts it looks who may change them. When that is somebody who is no administrator, it
prints this and no facts. When the last reading of the machine failed, it says so in its first line.

It has run behind the SSH servers of Windows Server 2022, Windows Server 2025 and Windows 11, on throwaway machines.
#>
[CmdletBinding()]
param()

# Commands come from Windows itself, whatever other folders this machine names
$env:PSModulePath = "$PSHOME\Modules"
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Get-PvoRights { param($Stream) return $Stream.GetAccessControl() }

function Test-PvoOthers {
    # Whether somebody who is no administrator may change the open file. The same rule as in Read-ProvasetFacts.ps1
    param($Stream)
    $acl = Get-PvoRights $Stream
    $trusted = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464', 'S-1-3-0')
    $sid = [System.Security.Principal.SecurityIdentifier]
    if ($acl.GetOwner($sid).Value -notin $trusted) { return $true }
    $write = 0x2 -bor 0x4 -bor 0x40 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
    foreach ($rule in $acl.GetAccessRules($true, $true, $sid)) {
        if ([string]$rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $trusted -and (([int]$rule.FileSystemRights) -band $write) -ne 0) { return $true }
    }
    return $false
}

$once = ''
if ([string]$env:SSH_ORIGINAL_COMMAND -cmatch '\Afacts-([0-9a-f]{32})\z') { $once = $Matches[1] }
if (-not $once) {
    [Console]::Out.Write("-----PROVASET REFUSED-----`n")
    exit 3
}
$folder = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData) + '\Provaset'
# The task leaves this file with one word when it could not read the machine the last time.
$last = 'ok'
try {
    if ([System.IO.File]::Exists("$folder\facts.error")) {
        $last = 'Unknown'
        $word = [System.IO.File]::ReadAllText("$folder\facts.error", [System.Text.Encoding]::ASCII)
        if ($word -cmatch '\A[A-Z][A-Za-z0-9]{0,59}\z') { $last = $word }
    }
}
catch { $last = 'Unknown' }
$text = ''
$why = 'Writable'
try {
    # The task may put a new file in its place while this one is read.
    $share = [System.IO.FileShare]'ReadWrite, Delete'
    $stream = [System.IO.File]::Open("$folder\facts.json", [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share)
    try {
        if (-not (Test-PvoOthers $stream)) {
            $why = 'TooLarge'
            if ($stream.Length -le 16MB) {
                $text = (New-Object System.IO.StreamReader($stream, [System.Text.Encoding]::ASCII)).ReadToEnd()
                $why = ''
            }
        }
    }
    finally { $stream.Close() }
}
catch {
    # Only the kind of the error: this output goes over the network.
    $e = $_.Exception
    while ($null -ne $e) {
        $why = $e.GetType().Name
        if ($e -is [System.IO.FileNotFoundException] -or $e -is [System.IO.DirectoryNotFoundException]) { $why = 'NoFacts'; break }
        if ($e -is [System.UnauthorizedAccessException]) { $why = 'NotAllowed'; break }
        $e = $e.InnerException
    }
}
if ($why) {
    [Console]::Out.Write("-----PROVASET FAILED $why-----`n")
    exit 2
}
$clock = [datetime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [System.Globalization.CultureInfo]::InvariantCulture)
[Console]::Out.Write("-----BEGIN PROVASET FACTS 2 $once $clock $last-----`n")
[Console]::Out.Write($text)
[Console]::Out.Write("`n-----END PROVASET FACTS $once-----`n")
exit 0
