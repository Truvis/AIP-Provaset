<#
.SYNOPSIS
Prints the facts about this Windows machine that its task has written. This is all that the account of the
scanner can do here.

.DESCRIPTION
The SSH server of Windows starts this program for the account "provaset", whatever that account asks for
(ForceCommand in sshd_config). It takes no parameters. It reads one file and writes nothing.

From outside it takes one word, the question of the scanner: "facts-" and 32 signs. It compares the word
with this form and prints the 32 signs around the document, so that the scanner knows that the answer was
made for its question. Nothing else is done with the word. Without it the program prints that it refuses.

This has never run on a real Windows machine: it was tested behind a real SSH server on Linux.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$once = ''
if ([string]$env:SSH_ORIGINAL_COMMAND -cmatch '\Afacts-([0-9a-f]{32})\z') { $once = $Matches[1] }
if (-not $once) {
    [Console]::Out.Write("-----PROVASET REFUSED-----`n")
    exit 3
}
$why = 'TooLarge'
try {
    $file = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData) + '\Provaset\facts.json'
    # The task may put a new file in its place while this one is read.
    $share = [System.IO.FileShare]'ReadWrite, Delete'
    $stream = [System.IO.File]::Open($file, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share)
    try {
        if ($stream.Length -le 16MB) {
            $text = (New-Object System.IO.StreamReader($stream, [System.Text.Encoding]::ASCII)).ReadToEnd()
            $clock = [datetime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [System.Globalization.CultureInfo]::InvariantCulture)
            [Console]::Out.Write("-----BEGIN PROVASET FACTS 1 $once $clock-----`n$text`n-----END PROVASET FACTS $once-----`n")
            $why = ''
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
exit 0
