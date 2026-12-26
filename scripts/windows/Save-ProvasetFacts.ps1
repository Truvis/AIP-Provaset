<#
.SYNOPSIS
Writes the facts about this Windows machine into one file, for the scanner of Provaset.

.DESCRIPTION
The task "Facts" in the folder "Provaset" of the Task Scheduler runs this as SYSTEM, every four hours and
after each start of the machine. It takes no parameters and no input, and it opens no connection. It runs
Read-ProvasetFacts.ps1 beside it, which only reads, and writes facts.json in C:\ProgramData\Provaset. There
only administrators and Windows itself may write, and the account of the scanner may only read.

When the reading fails, the old file stays and gets too old, and the scanner says so. The file facts.error
then holds one word, the kind of the error.

This has never run on a real Windows machine: it was tested with written answers on Linux.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$folder = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData) + '\Provaset'
$file = "$folder\facts.json"
$new = "$folder\facts.new"
$failed = "$folder\facts.error"
$why = 'NoDocument'
try {
    $lines = @(& "$PSScriptRoot\Read-ProvasetFacts.ps1")
    $last = $lines.Count - 1
    if ($last -ge 2 -and [string]$lines[0] -ceq '-----BEGIN PROVASET FACTS-----' -and [string]$lines[$last] -ceq '-----END PROVASET FACTS-----') {
        [System.IO.File]::WriteAllText($new, [string]::Join("`n", $lines[1..($last - 1)]), [System.Text.Encoding]::ASCII)
        # In one step, so that nobody reads half of a document
        if ([System.IO.File]::Exists($file)) { [System.IO.File]::Replace($new, $file, [NullString]::Value) }
        else { [System.IO.File]::Move($new, $file) }
        [System.IO.File]::Delete($failed)
        exit 0
    }
    if ($last -ge 0 -and [string]$lines[$last] -cmatch '^-----PROVASET FAILED ([A-Za-z0-9]{1,60})-----$') { $why = $Matches[1] }
}
catch {
    $e = $_.Exception
    while ($null -ne $e.InnerException) { $e = $e.InnerException }
    $why = $e.GetType().Name
}
try { [System.IO.File]::WriteAllText($failed, $why, [System.Text.Encoding]::ASCII) } catch { exit 1 }
exit 2
