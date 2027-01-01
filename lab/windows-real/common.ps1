# What the parts of the lab share. Windows PowerShell 5.1 reads this on a throwaway machine of GitHub Actions.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Lab = $PSScriptRoot
$Given = Split-Path $Lab                     # what the build job made: bin, windows, docs, content, lab
$Out = 'C:\lab'                              # what goes into the artifact
$Work = 'C:\labwork'                         # keys, never uploaded
$S = 'C:\Program Files\ProvasetSetup'
$Script = "$S\Prepare-ProvasetTarget.ps1"
foreach ($d in $Out, $Work) { if (-not (Test-Path $d)) { [void](New-Item -ItemType Directory $d) } }
$script:Bad = 0

function Say { param([string]$Text) Write-Host $Text }
function Check { param([bool]$Good, [string]$What) if ($Good) { Write-Host "GOOD  $What" } else { Write-Host "WRONG $What"; $script:Bad++; Add-Content "$Out\wrong.txt" $What } }
function Part {
    param([string]$Name, [scriptblock]$Do)
    Write-Host "::group::$Name"
    $t = [Diagnostics.Stopwatch]::StartNew()
    try { & $Do | Out-Host } catch { Write-Host "::endgroup::"; Write-Host "WRONG the lab itself stopped in '$Name': $($_.Exception.Message) at $($_.InvocationInfo.ScriptLineNumber)"; $script:Bad++; Write-Host '::group::where'; Write-Host $_.ScriptStackTrace }
    Write-Host ("took {0:N1} s" -f $t.Elapsed.TotalSeconds)
    Write-Host '::endgroup::'
}
function Native { param([string]$File, [string[]]$Words) $ErrorActionPreference = 'Continue'; & $File @Words 2>&1 | ForEach-Object { [string]$_ } }
function Timed {
    # A program with an end: its output, its errors and its exit code, or 'TIMEOUT' as the code
    param([string]$File, [string]$Words, [int]$Seconds = 40, [string]$In = '', [hashtable]$Environment = @{})
    $i = New-Object System.Diagnostics.ProcessStartInfo($File, $Words)
    $i.UseShellExecute = $false; $i.RedirectStandardOutput = $true; $i.RedirectStandardError = $true; $i.RedirectStandardInput = $true
    foreach ($k in $Environment.Keys) { $i.EnvironmentVariables[$k] = $Environment[$k] }
    $t = [Diagnostics.Stopwatch]::StartNew()
    $p = [System.Diagnostics.Process]::Start($i)
    $o = $p.StandardOutput.ReadToEndAsync(); $e = $p.StandardError.ReadToEndAsync()
    if ($In) { $p.StandardInput.Write($In) }
    $p.StandardInput.Close()
    $code = 'TIMEOUT'
    if ($p.WaitForExit($Seconds * 1000)) { $code = $p.ExitCode } else { try { & taskkill.exe /T /F /PID $p.Id 2>&1 | Out-Null } catch { $code = 'TIMEOUT' } }
    [void]$o.Wait(5000); [void]$e.Wait(5000)
    return @{ Code = $code; Out = [string]$o.Result; Err = [string]$e.Result; Seconds = $t.Elapsed.TotalSeconds }
}
function Show { param($R, [int]$Lines = 25) Write-Host "   exit $($R.Code), $('{0:N1}' -f $R.Seconds) s"; foreach ($n in 'Out', 'Err') { @($R[$n] -split "`r?`n" | Where-Object { $_ } | Select-Object -First $Lines) | ForEach-Object { Write-Host "   $($n.ToLower()): $_" } } }

function Get-OwnAddress { return @(Get-NetIPAddress -AddressFamily IPv4 -AddressState Preferred | Where-Object { $_.IPAddress -notmatch '^(127|169\.254|172\.)' } | Sort-Object InterfaceIndex | ForEach-Object IPAddress)[0] }

function Get-PageLines {
    # The lines of a block of docs/WINDOWS_SSH.md, word by word, with the three values of this machine filled in
    param([int]$Block, [string]$Key, [string]$From)
    $page = [IO.File]::ReadAllText("$Given\docs\WINDOWS_SSH.md")
    $m = [regex]::Matches($page, '(?ms)^ *```powershell\r?\n(.*?)^ *```')
    $hash = (Get-Content "$Given\windows\HASH").Trim()
    return @($m[$Block].Groups[1].Value -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ } | ForEach-Object { $_.Replace('THE HASH', $hash).Replace('ssh-ed25519 AAAA...', $Key).Replace('192.168.1.10', $From) })
}
function Start-Owner {
    # One line as a person types it into the window. Who is asked answers with the words.
    param([string]$Line, [string]$Answer = '', [string]$Log = '')
    Write-Host "PS> $Line"
    $t = [Diagnostics.Stopwatch]::StartNew()
    $ErrorActionPreference = 'Continue'
    if ($Line -like 'powershell.exe *') {
        $script:Said = @(Invoke-Expression "`$Answer | $Line 2>&1" | ForEach-Object { $x = [string]$_; Write-Host "  $x"; $x })
        $script:Code = $LASTEXITCODE
        Write-Host ("exit {0}, {1:N1} s" -f $script:Code, $t.Elapsed.TotalSeconds)
    }
    else { $script:Said = @(Invoke-Expression $Line | ForEach-Object { [string]$_ }); $script:Said | ForEach-Object { Write-Host "  $_" } }
}
function Save-State {
    param([string]$Name, [string]$Against = '', [switch]$Quiet)
    $line = "powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File '$S\Save-MachineState.ps1' -Name $Name"
    if ($Against) { $line += " -Against $Against" }
    Start-Owner $line | Out-Null
    Copy-Item "$S\state-*.txt", "$S\difference-*.txt", "$S\sshd_config-*.txt" $Out -ErrorAction SilentlyContinue
}
function New-Person {
    # An account of the lab with a password that nobody prints
    param([string]$Name)
    $word = 'Lab-' + [guid]::NewGuid().ToString('N') + '!A'
    $secret = ConvertTo-SecureString $word -AsPlainText -Force
    [void](New-LocalUser -Name $Name -Password $secret -Description 'for the lab')
    return New-Object pscredential($Name, $secret)
}
function New-Keys {
    # The key of the scanner and one of a stranger. Only their owner may read them, or ssh.exe refuses them.
    foreach ($n in 'key', 'other') {
        if (-not (Test-Path "$Work\$n")) {
            [void](Native "$env:SystemRoot\System32\OpenSSH\ssh-keygen.exe" @('-q', '-t', 'ed25519', '-N', '""', '-C', 'lab', '-f', "$Work\$n"))
            [void](Native 'icacls.exe' @("$Work\$n", '/inheritance:r', '/grant:r', "$($env:USERNAME):F"))
        }
    }
    return ((Get-Content "$Work\key.pub") -split ' ')[0..1] -join ' '
}
function Set-HostKey {
    param([string]$Address, [int]$Port = 22)
    $r = Timed "$env:SystemRoot\System32\OpenSSH\ssh-keyscan.exe" "-T 10 -t ed25519 -p $Port $Address" 30
    [IO.File]::WriteAllText("$Work\known_hosts", $r.Out.Replace("`r", ''))
    $p = Timed "$env:SystemRoot\System32\OpenSSH\ssh-keygen.exe" "-l -f $Work\known_hosts" 20
    return [regex]::Match($p.Out, 'SHA256:[A-Za-z0-9+/]{43}').Value
}
$Exe = "$Given\bin\provaset.exe"
function Read-Machine {
    param([string]$Address, [string]$Save = "$Out\facts.json")
    $r = Timed $Exe "facts --target ssh+windows://provaset@$Address --ssh-key $Work\key --known-hosts $Work\known_hosts" 120
    if ($Save) { [IO.File]::WriteAllText($Save, $r.Out) }
    return $r
}
function Try-Ssh {
    # ssh.exe of Windows as the thief of the key
    param([string]$Words, [int]$Seconds = 40, [string]$In = "exit`r`n", [string]$Key = 'key', [string]$Program = 'ssh.exe')
    return Timed "$env:SystemRoot\System32\OpenSSH\$Program" "-F NUL -i $Work\$Key -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=yes -o UserKnownHostsFile=$Work\known_hosts -o LogLevel=ERROR $Words" $Seconds $In
}
