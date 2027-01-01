# Scan one Windows 11 machine from your Linux machine

For the owner. About 30 minutes, most of it waiting (our estimate). Provaset runs on Linux and reads the Windows machine over the network. **It has run on throwaway machines only** (Windows Server 2022, 2025, Windows 11). So begin with a virtual machine and a snapshot. It may not be a domain controller, and not an [evaluation copy](WINDOWS_TESTING.md#5-the-licence).

You need Windows 11, 10 (1809 or later) or Server 2019 or later, and an administrator there. Both machines are in the same network. For a virtual machine set the network to "Bridged", or add a second network card "Host-only". With "NAT" alone the scanner cannot reach it.

## Set up

1. **Find both addresses.** On Windows click Start, type `cmd`, press Enter, type `ipconfig`, and look for "IPv4 Address". On Linux type `hostname -I`. When it shows several, take the one that begins like the one of Windows. Below, Linux has `192.168.1.10`.
2. **Open the console in the browser of the Windows machine**, in the same way as on your own computer ([how](CONSOLE_GUIDE.md)). Then everything is already there. Machines, "Add a machine", "Windows, over SSH". Type the address of the Windows machine. Take or make a key. Click "Download Prepare-ProvasetTarget.ps1".
   Without the console: `scripts/scan-ssh.sh --windows --show-key` shows the lines on Linux, and the file is in `scripts/windows`. Bring both over with the shared folder or the clipboard of the virtual machine. The file goes into "Downloads".
3. **On Windows** click Start, type `powershell`, choose "Run as administrator". Not PowerShell 7.
4. **Paste the lines from step 2, one by one.** They look like this:

   ```powershell
   mkdir 'C:\Program Files\ProvasetSetup' -Force | Out-Null; Copy-Item "$HOME\Downloads\Prepare-ProvasetTarget.ps1" 'C:\Program Files\ProvasetSetup'
   (Get-FileHash 'C:\Program Files\ProvasetSetup\Prepare-ProvasetTarget.ps1').Hash -eq 'THE HASH'
   Unblock-File 'C:\Program Files\ProvasetSetup\Prepare-ProvasetTarget.ps1'
   powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File 'C:\Program Files\ProvasetSetup\Prepare-ProvasetTarget.ps1' -Key 'ssh-ed25519 AAAA...' -From 192.168.1.10
   ```

   The second one must say `True`. The last one ends with the address of the Linux machine: when it says `ADDRESS-OF-THE-SCANNER`, put the address there. It shows a list of what it will do. To see only the list, add `-WhatIf`. Type `yes` when the list is right.
5. **Wait.** Windows may first fetch its SSH server. That can take 20 minutes, and nothing moves on the screen. The end is `Done. The scanner can read this machine now`, with a line `ED25519  SHA256:...`. That is the host key.

## Scan

6. **In the console**, go on: "I ran the commands, continue". Paste the line with the host key. When both are the same, approve it.
7. The access check says "The login works". Start the first scan.
   Without the console: `scripts/scan-ssh.sh --windows ADDRESS-OF-WINDOWS`.

**What the first scan shows:** your Windows and its build. When it says "there is no version data" for it, no flaw was looked for. The data is got on Linux, once, in about 20 minutes: `scripts/get-version-data.sh --for "windows programs"`. Then scan again.

The facts are up to four hours old, because a task on Windows writes them. Newer ones: restart Windows, or type as administrator `Start-ScheduledTask -TaskPath \Provaset\ -TaskName Facts` and wait two minutes.

## Take it back

The page of step 2 has this line too. There it compares the hash first:

```powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File 'C:\Program Files\ProvasetSetup\Prepare-ProvasetTarget.ps1' -Undo
```

It removes the account, the key, the task, the rule of the firewall, and the SSH server if the script installed it and nobody else uses it. At its end it says what stays. Windows holds the folder `C:\Users\provaset` until the next restart: then paste the line once more. At the end delete the folder `C:\Program Files\ProvasetSetup`, and remove the machine in the console.

## If something is wrong

`-Check` in the place of `-Undo` changes nothing. It shows one line for each part.

| You see | What to do |
| --- | --- |
| "Windows has to restart" | Nothing is broken. Restart, and paste the last line of step 4 again |
| `STOPPED`, `Reason:` and `Where:` | Send us these lines. When it does not say "Nothing was changed", run `-Undo` |
| A line with `BAD` | Send us the line, and run `-Undo`. A line with `?` is a note |
| "does not lie where only administrators can change it" | Do the first line of step 4 again |
| The first line of step 4 does not find the file | The window runs under another account. Write `C:\Users\YOUR-NAME` in the place of `$HOME` |
| Red text and no line of ours | Something protects the machine. Leave it on, and send us its name |
| Windows did not install its SSH server | Windows Update, or a policy. Settings, System, Optional features shows more |
| The machine does not answer | Is the address right, and the network not "NAT"? Is another firewall between the two? |
| The login was refused | The key works from the address behind `-From` only. Do the last line of step 4 again with the right one |
| "other host keys" or "hours old" | Start the task as above, and scan again |

**What to send us**: the text of the window from step 4, and what the scan says. Look through it first: it can hold the names of your computer and your account.

What a thief of the key could do: [SECURITY.md](SECURITY.md#210-windows-over-ssh).
