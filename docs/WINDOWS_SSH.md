# Scan one Windows 11 machine from your Linux machine

For the owner. About 30 minutes, most of it waiting (our estimate). Provaset runs on Linux and reads the Windows machine over the network. **This has never run on a real Windows.** So take a snapshot of the machine first, and use one that nobody needs. It may not be a domain controller, and not an [evaluation copy](WINDOWS_TESTING.md#5-the-licence).

You need Windows 11, 10 (1809 or later) or Server 2019 or later, and an administrator there. Both machines are in the same network.

## Set up

1. **On Linux**, find the address: `hostname -I`. Below it is `192.168.1.10`.
2. **In the console**: Machines, "Add a machine", "Windows, over SSH". Type the address of the Windows machine. Take or make a key. The next page has a button that downloads `Prepare-ProvasetTarget.ps1`, its hash, and the lines for step 4.
   Without the console: `scripts/scan-ssh.sh --windows --show-key` shows the same lines, and the file is in `scripts/windows`.
3. **On Windows**, make the folder `C:\ProvasetSetup` and copy the file into it. Click Start, type `powershell`, choose "Run as administrator". Not PowerShell 7.
4. **Paste the lines from step 2, one by one.** They look like this:

   ```powershell
   (Get-FileHash C:\ProvasetSetup\Prepare-ProvasetTarget.ps1).Hash -eq 'THE HASH'
   Unblock-File C:\ProvasetSetup\Prepare-ProvasetTarget.ps1
   powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File C:\ProvasetSetup\Prepare-ProvasetTarget.ps1 -Key 'ssh-ed25519 AAAA...' -From 192.168.1.10
   ```

   The first one must say `True`. The third one shows a list of what it will do. To see only the list, add `-WhatIf`. Type `yes` when the list is right.
5. **Wait.** Windows may first fetch its SSH server from Windows Update. That can take 20 minutes, and nothing moves on the screen. The end is `Done. The scanner can read this machine now`, with a line `ED25519  SHA256:...`. That is the host key.

## Scan

6. **In the console**, go on: "I ran the commands, continue". Paste the line with the host key. When both are the same, approve it.
7. The access check says "The login works". Start the first scan. The machine then stands in the lists like the Linux ones.
   Without the console: `scripts/scan-ssh.sh --windows ADDRESS-OF-WINDOWS`.

The facts are up to four hours old, because a task on Windows writes them. Newer ones: restart Windows, or type as administrator `Start-ScheduledTask -TaskPath \Provaset\ -TaskName Facts` and wait two minutes.

## Take it back

```powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File C:\ProvasetSetup\Prepare-ProvasetTarget.ps1 -Undo
```

It removes the account, the key, the task, the rule of the firewall, and the SSH server if the script installed it. At its end it says what stays. Then delete the folder, and remove the machine in the console.

## If something is wrong

`-Check` in the place of `-Undo` changes nothing. It shows one line for each part, and `BAD` where something is wrong.

| You see | What to do |
| --- | --- |
| `STOPPED` and `Reason:` | Send us both lines. If something was changed before it, run `-Undo` |
| Red text and no line of ours | Something protects the machine. Leave it on, and send us its name |
| Windows did not install its SSH server | Windows Update, or a policy. Settings, System, Optional features shows more |
| The machine does not answer | Is the address right? Is another firewall between the two? |
| The login was refused | The key works from the address behind `-From` only. Run step 4 again with the right one |
| "other host keys" or "hours old" | Start the task as above, and scan again |

**What to send us**: the text of the window from step 4, and what the scan says. Look through it first: it can hold the names of your computer and your account.

What a thief of the key could do, and what this cannot prove, stands in [SECURITY.md](SECURITY.md#210-windows-over-ssh).
