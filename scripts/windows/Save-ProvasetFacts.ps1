<#
.SYNOPSIS
Writes the facts about this Windows machine into one file, for the scanner of Provaset.

.DESCRIPTION
The task "Facts" in the folder "Provaset" of the Task Scheduler runs this as SYSTEM, every four hours and
after each start of the machine. It takes no parameters and no input, and it opens no connection. It runs
Read-ProvasetFacts.ps1 beside it, which only reads, and writes facts.json in C:\ProgramData\Provaset. There
only administrators and Windows itself may write, and the account of the scanner may only read.

When the reading fails, the old file stays, and the file facts.error holds one word, the kind of the error.
The scanner gets this word with the old facts and says it in its report.

It has run as SYSTEM on Windows Server 2022, Windows Server 2025 and Windows 11, on throwaway machines.
#>
[CmdletBinding()]
param()

# Commands come from Windows itself. A folder for modules that somebody else may change would give him full rights here
$env:PSModulePath = "$PSHOME\Modules"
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
        $bytes = [System.Text.Encoding]::ASCII.GetBytes([string]::Join("`n", $lines[1..($last - 1)]))
        # Always a new file, never one that lies there already with rights of its own
        [System.IO.File]::Delete($new)
        $stream = New-Object System.IO.FileStream($new, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) } finally { $stream.Close() }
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
