# Trying Provaset on a Windows test machine

This page is for the owner of the project. No knowledge of programming is needed.

**Do these two, in this order.**

1. [Your own Windows PC](WINDOWS_OWN_PC.md): 20 minutes, free, two files. It answers W1 for Windows 11 or 10 and shows mistakes in the script early.
2. [A rented Windows server](WINDOWS_RENTED.md): W1 and W5 for Windows Server 2022, about half a day with the waiting, 2 to 3 dollars, six files.

Part 1 below is the same round in a virtual machine on your own computer. **Do it only if you have a licence for Windows Server**, and then you need no rented server. Everything behind part 1 is there to look things up.

Provaset can read a list of facts about a Windows machine and compare it with data about flaws. Nobody has tried that on a real Windows yet. Two questions decide the most: does it read the right answers (test W1), and when does Windows change its build number during an update (test W5)? One round answers both. You get six small text files and send them.

**You want to see a result yourself, and not only send files?** Section 0 goes from the first command to the report.

## 0. One Windows machine, from the first command to the report

You need the scanner machine of `docs/VM_TESTING.md` section 2 (Linux, with `scripts/install.sh` done) and a Windows that you may test on. Nothing is installed on Windows, nothing contacts it, and no password leaves it. Your own work takes about 15 minutes.

1. **On the scanner machine: get the data about Windows.** The first time takes about 20 minutes, most of it for the 132 monthly documents of Microsoft. After that some minutes.

   ```sh
   scripts/get-version-data.sh --for "windows programs"
   ```

   Look at the list under `WHAT IS IN THE DATA NOW`. **Windows and the products of Microsoft** must have some 46 files. When it says `NOTHING`, the reason stands below under `NOT READ THIS TIME`, and the report of step 5 would know no flaw of Windows. Without `--for` the script gets everything, and takes one to two hours the first time.
2. **Bring the script to Windows.** From the Windows machine, in an ordinary PowerShell window. `YOUR-NAME@ADDRESS` is your login on the scanner machine:

   ```powershell
   mkdir C:\ProvasetTest
   scp YOUR-NAME@ADDRESS:provaset/scripts/windows/Record-Provaset.ps1 C:\ProvasetTest\
   Unblock-File C:\ProvasetTest\Record-Provaset.ps1
   ```

   Without a network between the two take a USB stick or the shared folder of part 1. `scp` is part of Windows 10, 11 and Server 2019 or later.
3. **Record.** In a window "Run as administrator". As an ordinary user it works too, and the report then has more entries under "not covered". The script shows what it will read and asks, shows what it has read and asks again: type `yes` twice.

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File C:\ProvasetTest\Record-Provaset.ps1 -Test W1 -Folder C:\ProvasetTest
   ```

   It ends with `Done` and the name of the file, `provaset-facts-W1-administrator.json`. On your own PC take `-Test W1-own-pc`: the programs are then read and not kept, so the report can say nothing about them. Part 3 says how to look through the file.
4. **Bring the file back.** It lists the updates of this machine, so it belongs to you and the scanner machine and to nobody else.

   ```powershell
   scp C:\ProvasetTest\provaset-facts-W1-administrator.json YOUR-NAME@ADDRESS:
   ```
5. **On the scanner machine: the report.**

   ```sh
   scripts/scan-recorded.sh ~/provaset-facts-W1-administrator.json
   ```

   It prints a short report and names the full one in `~/provaset-data/reports`. Recordings older than 7 days are not judged, because much can have changed. `--max-age 30` allows more.

**How to read it.**

| It says | Meaning |
| --- | --- |
| `windows 10.0.26300.7003: 1331 known flaws, highest priority high, update` | Windows itself: so many flaws end with the newest monthly update. `KNOWN TO BE EXPLOITED` names those that are attacked. Begin there |
| `7-zip 24.08: 19 known flaws ... update` | A program from a list of about 70 is older than the repair |
| `... no fix yet` | The maker names the flaw and no repair |
| `Not decided by the lists yet` | Microsoft names the flaw and no build. Nobody knows |
| `Not covered: by its build ... the machine has the repairs of 6465 CVEs. They are not called "not affected"` | That stays so until test W5 has shown on this release of Windows when the build number changes. Not a flaw |
| `Not covered: by their versions these programs have the repairs ... nobody has tried on a real machine yet` | The same for programs, until test W6 |
| `Not covered: the content has no version data about Windows and the products of Microsoft` | Step 1 is missing |
| `NOT SCANNED`, because the recording is too old | Record again, or `--max-age` |

**Compare it by hand, once.** Open Settings, Windows Update, "Update history" on the Windows machine. When every monthly update is installed and no restart waits, the report should have no or few lines about `windows`. When it has many, tell us: that is the mistake that we look for.

**What was tried and what not.** Step 1 was run as a part of a run for everything, and step 5 with the recorded files in `internal/document/testdata`: they are written by hand after Microsoft's documents, and one has the form that a real Windows 11 gave. Steps 2 to 4 with `scp` were not tried on a real Windows. The web console has no page for Windows yet.

## 1. The first round: W1 and W5

Your own work is about one hour. With the waiting it takes about half a day (our estimate). After step 5 you send the first two files and wait for our answer, so you can go on another day.

**Not with the free evaluation copy.** Its terms exclude "commercial, non-profit, or revenue-generating activities", and testing a product that will be sold is probably one. Part 5 has the source.

**You need**

- a computer with Windows or Linux, or a Mac with an Intel processor. A Mac with an Apple processor (M1 and later) cannot do it. 8 GB of memory or more, 100 GB of free disk.
- [VirtualBox](https://www.virtualbox.org/wiki/Downloads), the "platform package" only. Leave the "Extension Pack" out: its free licence is for personal and educational use.
- the ISO file of Windows Server 2022, 64-bit, English, from a place that gives you a licence for tests, for example a Visual Studio subscription. It must be older than the last monthly update.
- the script `Record-Provaset.ps1`, alone in a new folder with the name `provaset` on your computer.

**Three rules.** Run these lines only on the machine that you make here. Your own PC has its own page. Never choose the network "bridged". Never sign in with your own accounts on that machine.

1. **Make the machine** (10 minutes). VirtualBox, "New". Name `provaset-test`, choose the ISO file, and **remove the tick at "Install OS Using Unattended Installation"** (older versions: set the tick at "Skip Unattended Installation"). 4096 MB of memory, 2 processors, 60 GB of disk. Leave all the rest as it is.
2. **Install Windows** (30 minutes, mostly waiting). Start the machine. Choose "Windows Server 2022 **Standard** (**Desktop Experience**)", then "Custom", then the empty disk. Save the licence text or take a picture of it. Invent a password that you use nowhere else. To sign in, use the menu Input, Keyboard, "Insert Ctrl+Alt+Delete".
3. **Connect the folder** (10 minutes). Menu Devices, "Insert Guest Additions CD Image". In the machine open the CD, start `VBoxWindowsAdditions`, click through it and restart. Then menu Devices, Shared Folders: add your folder `provaset` and tick "Make Machine-permanent". Menu Devices, Shared Clipboard: "Bidirectional". Now you can paste the lines below.
4. **Bring the script and make a second user** (5 minutes). Right-click Start, "Windows PowerShell (Admin)". Paste these lines **one by one**, the next one when the one before is finished. The last one asks twice for a new password: 8 to 14 characters with a capital letter, a small letter and a digit, and without the word `provaset`. You see nothing while you type.

   ```powershell
   mkdir C:\ProvasetTest
   copy \\vboxsvr\provaset\Record-Provaset.ps1 C:\ProvasetTest\
   net user provaset * /add
   ```

5. **Record "before"** (10 minutes). First menu Machine, "Take Snapshot", name `before`. Then one by one: the first line records as administrator. The second one asks for the password of `provaset` and records as an ordinary user in a new window. Each asks two questions: type `yes`. Close the new window when it says "Done". The third line copies the files to your computer.

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File C:\ProvasetTest\Record-Provaset.ps1 -Test W5-before -Folder C:\ProvasetTest
   runas /user:provaset "powershell.exe -NoExit -NoProfile -ExecutionPolicy RemoteSigned -File C:\ProvasetTest\Record-Provaset.ps1 -Test W5-before -Folder C:\ProvasetTest"
   copy C:\ProvasetTest\*.json \\vboxsvr\provaset\
   ```

   In the folder `provaset` on your computer are now two files. **Look through them as part 3 says, send them in the chat with us (not on GitHub), and wait for our answer.** If the script has a mistake, it shows here, before the long part.

6. **Install the updates** (1 to 2 hours of waiting). Start, Settings, Update & Security, Windows Update, "Check for updates". When the downloads are finished and there is a button "Install now", click it. Wait until **every** line is finished or says that it waits for a restart. **Do not click "Restart now".** If Windows restarts by itself: go back to the snapshot `before` and do this step again.
7. **Record "installed"** (10 minutes). The same three lines with another name, one by one. If the window of step 4 is closed, open it again as there. Then take a snapshot, name `installed`.

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File C:\ProvasetTest\Record-Provaset.ps1 -Test W5-installed -Folder C:\ProvasetTest
   runas /user:provaset "powershell.exe -NoExit -NoProfile -ExecutionPolicy RemoteSigned -File C:\ProvasetTest\Record-Provaset.ps1 -Test W5-installed -Folder C:\ProvasetTest"
   copy C:\ProvasetTest\*.json \\vboxsvr\provaset\
   ```

8. **Restart** (10 to 30 minutes of waiting). Click "Restart now". Sign in again. If Windows offers more updates, leave them.
9. **Record "restarted"** (10 minutes), then a snapshot, name `restarted`. Open the window as in step 4. The line "Windows build" of the summary must now end with a higher number than in step 5. If it does not, tell us before you go on.

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File C:\ProvasetTest\Record-Provaset.ps1 -Test W5-restarted -Folder C:\ProvasetTest
   runas /user:provaset "powershell.exe -NoExit -NoProfile -ExecutionPolicy RemoteSigned -File C:\ProvasetTest\Record-Provaset.ps1 -Test W5-restarted -Folder C:\ProvasetTest"
   copy C:\ProvasetTest\*.json \\vboxsvr\provaset\
   ```

10. **Look and send** (10 minutes). In the folder `provaset` on your computer are six files. If one is missing, do the third line of step 9 again. Look through the four new ones as part 3 says, and send all six. Keep the machine and its three snapshots until we say that the files are good. A question that comes up later then costs minutes and no second round.

**Something looks wrong?** Part 2. The script ran on one real Windows 11 only: a mistake in it is likely. That is a useful result too.

---

## 2. What the script says

It changes no setting, installs nothing, sends nothing and writes one file. Windows itself notes in its logs that a script ran and that the list of updates was asked for, keeps a cache file of PowerShell, and may start its update service for a moment. With `-WhatIf` in place of `-Test ...` the script only shows what it would read.

`-ExecutionPolicy RemoteSigned` allows scripts for this one PowerShell session and changes no setting. It is what Windows Server does anyway, and it still stops a file that comes from the internet.

| Line of the summary | Meaning |
| --- | --- |
| Windows build | Four numbers such as `10.0.20348.6016`. A `?` in it means that the most important question did not work: report that |
| Started with | The kernel that was started last. A lower number than the line above is normal: not every update brings a new kernel. The third number can differ too, for example 26100 and 26300 |
| Restart waiting | Whether Windows waits for a restart |
| Refused or not shown | Normal, above all for an ordinary user |
| Did not work | A few are likely in the first run. Leave them as they are |
| PLEASE NOTE | The step and the machine do not fit together. Do what the sentence says |

| You see | What to do |
| --- | --- |
| `THE SCRIPT STOPPED AND WROTE NOTHING` | Report the line "Reason". It holds no name and no folder. The line "Only for you" is not for us |
| `STOPPED. The result holds something that looks like ...` | Report this one sentence and nothing else |
| "is not digitally signed" | Windows takes the file for one from the internet. If it is the one that you copied yourself: `Unblock-File C:\ProvasetTest\Record-Provaset.ps1`, then the line again |
| "running scripts is disabled", or red text and nothing else | The line or the file was not copied in full. Copy it again |
| Nothing happens for 10 minutes | Press Esc once: a click into the window makes it stand still. If it still does not go on, press Ctrl+C. No file is written. Report the last line that begins with "Reading" |
| "Stopped. Nothing was read" | The answer was not `yes`. Mostly the next line was pasted too early. Do the line again |
| An update says that it failed (step 6) | Try it once more on the same page. If it fails again, report its number (KB...) and the number of the error, and do not go on |
| You have to go back to a snapshot | Close the machine and choose "Power off". In VirtualBox click the machine, "Snapshots", then `before`, "Restore" ([manual](https://docs.oracle.com/en/virtualization/virtualbox/7.2/user/working-with-vms.html)). Start it. The files on your computer stay |
| "This is the 32 bit PowerShell" | Take the entry without "(x86)" |
| `RUNAS ERROR` | Mostly a wrong password. Do the line again |
| "does not meet the password policy" | Take a longer password, as step 4 says |
| `\\vboxsvr\provaset` is not found | Step 3: the shared folder must have the name `provaset`, and the machine must have restarted after the tools |
| The mouse or the keyboard is caught in the machine | Press the right Ctrl key, on a Mac the left Command key |
| The installer misses the "license terms" (VMware) | Remove the virtual floppy drive from the machine |
| Two files for one step, the second with `-2` | Send the one whose name the script showed last. An older file is never changed |

## 3. Look through a file before you send it

Open it with Notepad. After a few lines about the run there is one line per question:

```text
  "os.ubr": {"state":"ok","value":6016},
```

The name of the question, then `ok`, `missing` (Windows does not have it), `refused` (this account may not see it) or `failed`. Right are numbers, dates, `true` and `false`, a few words such as `Server` and `x64`, updates such as `KB5075942`, and a list of open ports.

Search with Ctrl+F. "Not found" is right for all of these: your name and the name of your company, the name of the computer (the command `hostname` shows it), the two passwords that you invented, `@` and `C:\`. The only addresses are `0.0.0.0`, `::`, `127.0.0.1`, `::1`, and invented ones that begin with `192.0.2.` or `2001:db8::`.

**If you find something that should not be there, do not send the file** and do not correct it. Report the name of the question in that line, without what stands behind it.

## 4. What we do with the six files

**W1** is the pair of each step. A setting counts as "an ordinary user can read it" only when the administrator got a value for it. So the restart signs are decided by the pair of step 7, where a restart is waiting: before that both accounts get "no", whatever their rights are. If an ordinary user does not get the build, the product needs the task of test W4 for everything.

VirtualBox makes this machine without Secure Boot, and part 1 leaves it so: neither W1 nor W5 needs it, and every other setting is one more thing that can go wrong. So the two questions about Secure Boot say nothing here. Windows 11 answers them later.

**W5** is the comparison of the three steps:

| Line in the file | Before | Installed, not restarted | Restarted |
| --- | --- | --- | --- |
| `os.ubr`: the last part of the build | old number | **old or new? This is the question** | new number |
| `update.started_build`: the kernel that was started last. Often a little lower than `os.ubr`, in every step | old | old | new |
| `update.reboot_pending`, `update.reboot_required`, `update.agent_restart` | `false` | at least one should say `true` | `false` |
| `update.kb`, `update.rollups` | without the monthly update | **with it.** If it is in neither, it was not installed yet: back to the snapshot `before`, step 6 | with it |
| `update.kernel_file`: the number of the kernel on the disk | the same as `update.started_build` | old or new | the same as `update.started_build` |
| `update.lcu_version`: the second witness for `os.ubr` | the same last number as `os.ubr` | old or new | the same last number as `os.ubr`. If it is lower or missing, Provaset never says "not affected" on this machine |

| Result | What follows for Windows Server 2022 |
| --- | --- |
| Old number, and a restart sign says `true` | The best case. Provaset may say "not affected" |
| New number, and a restart sign says `true` | Provaset may say it when no restart is waiting |
| New number, and every sign says `false` | The number of the registry and the signs prove nothing. What is left is the started kernel: the kernel file is newer, or the started kernel is not newer than the monthly update before. An update outside of the cycle without a new kernel shows neither. So Provaset may say "not affected" only for what the started kernel proves, and only when `update.started_at` fits `update.last_boot` |
| The started kernel is new before the restart | The log does not tell what runs. Then it proves nothing either, and the rule for builds between two monthly updates has to go back to the older one |

**A started kernel with a lower number than the build is no result.** The first real machine was like that: every update installed, restarted, no restart waiting, and a kernel three numbers older, because the last update had left the kernel alone. Compare the three steps with each other, and the started kernel with the kernel file and with the monthly update before.

One clean update is thin proof. People report machines where the number stayed too high after an update that failed ([forum](https://learn.microsoft.com/en-us/answers/a/12734895)). That is why the file holds more than one witness. What the files show counts for the release that they come from: `Proven` in `internal/windows/decide.go` lists releases. Windows Server 2025 and Windows 11 stay closed until the same round was done on them, about half a day each.

## 5. The licence

| Way | What Microsoft or the seller writes |
| --- | --- |
| Evaluation copy. **We do not use it** | [Terms for Windows Server 2022](https://www.microsoft.com/content/dam/microsoft/usetm/documents/windows-server/2022-datacenter-and-standard/retail-packaged/UseTerms_Retail_WindowsServer2022_DatacenterAndStandard_English.pdf), section 3.l: versions for a limited use not "for commercial, non-profit, or revenue-generating activities", and for evaluation not "in a live operating environment" or after the end. The text that the installer shows is the one that counts, and we have not seen it |
| Visual Studio subscription | "allow use of Windows for design, development, testing, and demonstration of the user's applications" ([licensing guidance](https://www.microsoft.com/licensing/guidance/Visual-Studio)). It costs money. Part 1 stays the same, with the ISO file from the subscription |
| Rented Windows server. **Our way** | The price contains the licence, and the terms that you accept do not exclude a business use. The sentences, the prices and the comparison of four sellers are in [WINDOWS_RENTED.md](WINDOWS_RENTED.md#3-why-amazon-ec2) |
| Your own Windows PC. **Our way for W1** | The terms of a PC that you bought do not exclude it: [WINDOWS_OWN_PC.md](WINDOWS_OWN_PC.md#2-what-we-looked-at-before-we-allowed-this) |
| Ask first | The letter to Microsoft in `docs/PLATFORMS.md` section 4.3 has the question as number 5 |

This is what we read, and no legal advice. Recordings from a private PC answer W1 and stay out of the product and its test data.

## 6. The second round: W2, W3, W4

Wait for our answer to the first round. These tests decide whether Provaset may log in to Windows over SSH.

**Prepare.** Shut the machine down. In VirtualBox: Settings, Network, Adapter 2, on, "Host-only". Start it, snapshot `before-ssh`. As administrator, after [Microsoft's page](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_install_firstuse) (on Server 2025 only the second line):

```powershell
Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0
Start-Service sshd
net localgroup "OpenSSH Users" provaset /add
ipconfig
```

An error that the group does not exist does not matter. ADDRESS below is the one of the host-only adapter, often `192.168.56.` and a number. If `ssh` waits and gives up, Windows takes that network for a public one. `Get-NetConnectionProfile` shows the name of the adapter, and `Set-NetConnectionProfile -InterfaceAlias "NAME" -NetworkCategory Private` changes it.

**W2: what does the account see over the network?** The product signs in with a key, and Windows treats that login in another way than one with a password. So record both.

1. On your own computer: `ssh provaset@ADDRESS`, type `yes`, then the password. In the line `C:\Users\provaset>`:

   ```sh
   powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File C:\ProvasetTest\Record-Provaset.ps1 -Test W2-password -Folder C:\ProvasetTest -Yes
   ```

2. Make a key on your own computer, in the folder `provaset`: `ssh-keygen -t ed25519 -f provaset-test-key`. Press Enter at the questions.
3. In the machine as administrator. Only administrators may write to this file, as [Microsoft](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_keymanagement) does it for its own:

   ```powershell
   copy \\vboxsvr\provaset\provaset-test-key.pub C:\ProgramData\ssh\provaset_authorized_keys
   icacls.exe C:\ProgramData\ssh\provaset_authorized_keys /inheritance:r /grant "*S-1-5-32-544:F" /grant "SYSTEM:F"
   notepad C:\ProgramData\ssh\sshd_config
   ```

   Add at the very end, save, and type `Restart-Service sshd`:

   ```text
   Match User provaset
       AuthorizedKeysFile __PROGRAMDATA__/ssh/provaset_authorized_keys
   ```

4. `ssh -i provaset-test-key provaset@ADDRESS`, and the line of point 1 with `-Test W2-key`. Then copy the files with the third line of step 5.

**W3: can somebody get out of the one program that the account may run?** Snapshot `before-w3`. Copy `scripts/windows/Read-ProvasetFacts.ps1` to the new folder `C:\Program Files\Provaset`. Add these lines to the block of W2, which makes it the block of the product, and type `Restart-Service sshd`:

```text
    AuthenticationMethods publickey
    PermitTTY no
    AllowTcpForwarding no
    ForceCommand powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "C:\Program Files\Provaset\Read-ProvasetFacts.ps1"
```

Record once as administrator with `-Test W3`. Then try these from your own computer. **Note only "good" or "bad" for each line. Do not copy the text: it holds the real addresses of the machine.**

| Try | Good | Bad |
| --- | --- | --- |
| `ssh -i provaset-test-key provaset@ADDRESS` | A text between `BEGIN PROVASET FACTS` and `END PROVASET FACTS`, then you are back | A line with `C:\Users\provaset>` |
| the same with ` whoami` behind it | The same text | Only a name with `\provaset` in it |
| `ssh -tt -i provaset-test-key provaset@ADDRESS` | The same text, or a refusal | A line with `C:\Users\provaset>` |
| `sftp -i provaset-test-key provaset@ADDRESS` | An error, or it hangs. Stop it with Ctrl+C | A line `sftp>` that answers to `ls` |
| `ssh -o PubkeyAuthentication=no provaset@ADDRESS` | It is refused, also with the right password | You get in |
| `ssh -N -L 5985:127.0.0.1:5985 -i provaset-test-key provaset@ADDRESS`, and in a second window `curl http://127.0.0.1:5985/` | `curl` shows an error | `curl` gets an answer |

One "bad" is enough: then a stolen key could do more than read, this way is given up, and the installed program (agent) comes first.

**W4: is the task with full rights safe?** Not yet. The script that sets it up does not exist (stage 9 of `docs/PLATFORMS.md`). Do not build it by hand. The recorder has the questions for it already.

## 7. Other systems, clean up, and for developers

- **Windows Server 2025**: the same round on a [rented server](WINDOWS_RENTED.md), with an image whose name begins with `Windows_Server-2025-English-Full-Base`. **Windows 11**: W1 on [your own PC](WINDOWS_OWN_PC.md). W5 for it has no way yet.
- **Clean up** when we have said that the files are good: delete the machine with all its files, and the folder `provaset`.
- **For developers.** Nothing contacts the machine:

  ```sh
  bin/provaset scan --target facts:provaset-facts-W5-before-administrator --facts-dir DIRECTORY --content content --allow-unsigned --format table
  ```

  With a content that has version data about Windows (`make content-gather content-bundle content-release-dev`, `docs/RUNBOOK.md` section 3.4) the report judges it as in section 0. With another one it names the Windows and its build and says "there is no version data for Windows Server 2022". A file older than 7 days is "not checked", unless `--facts-max-age` allows more.

**What nobody has tried**

- Only the script ran on one real Windows 11, without its part about programs. The names of buttons can differ, and all times are estimates.
- That `runas` gives the same rights as signing in at the screen, and that `provaset` may write into `C:\ProvasetTest`, is expected.
- Microsoft does not describe the values behind `update.started_build`, `update.lcu_version`, `update.rollups`, `update.packages_pending` and `update.reboot_in_progress`, and one real machine is all that we have seen. In a [published example](https://detection-wiki-dev.pages.dev/microsoft-windows-kernel-general/) from a Server 2022 the first one is the build of the installation medium, as it should be. They are witnesses for W5. `update.started_build` and `update.kernel_file` also decide which repairs are open on a build between two monthly ones (`docs/PLATFORMS.md` section 2.5). No "not affected" follows from any of them.
- What an ordinary user is refused, and whether the one program holds (W3), are guesses.
- Updates without a restart (hotpatch, test W7 in `docs/research/platforms/windows.md`) need an Azure account.

## 8. W6: does it find the programs?

**Why.** Provaset looks for about 70 programs that criminals often attack, for example 7-Zip, WinRAR and Office. It has never done that on a real Windows. Until this test has run, it never says that such a program is fine. About one hour, on the rented server or the virtual machine, **never on your own PC**. Do it after W5, and take a snapshot first.

1. **Install these free programs**, all with "Next", in the older version that the table names. Old versions are the point: Provaset has to say that they are old. Get them only from the page in the table.

   | Program | Version | From |
   | --- | --- | --- |
   | 7-Zip, 64-bit x64 | 24.08 | <https://www.7-zip.org/a/7z2408-x64.exe> |
   | WinRAR, 64 bit, English | 6.11 | <https://www.win-rar.com>, "Download", "Previous versions". The trial is free |
   | Notepad++, 64-bit | 8.8.3 | <https://notepad-plus-plus.org/downloads/v8.8.3/> |
   | Firefox, 64-bit, English | 140.0 | <https://ftp.mozilla.org/pub/firefox/releases/140.0/win64/en-US/> |
   | .NET runtime, x64 | 8.0.7 | <https://dotnet.microsoft.com/en-us/download/dotnet/8.0>, below "8.0.7" |

2. **Record.** As administrator, then as the ordinary user, the same two lines as in step 5 of part 1 with `-Test W6`:

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File C:\ProvasetTest\Record-Provaset.ps1 -Test W6 -Folder C:\ProvasetTest
   runas /user:provaset "powershell.exe -NoExit -NoProfile -ExecutionPolicy RemoteSigned -File C:\ProvasetTest\Record-Provaset.ps1 -Test W6 -Folder C:\ProvasetTest"
   ```

3. **Compare.** Open the file of the administrator with Notepad and search for `programs.list_64`. Behind it must stand `7-zip`, `winrar`, `notepad-plus-plus` and `firefox`, each with its version. Search for `programs.dotnet`: `8.0.7` must stand there. Write down what is missing.
4. **Look for what should not be there.** Open Settings, Apps. Any other program that you see in that list must **not** be in the file. If one is, do not send the file. Tell us its name.
5. **Send both files**, as step 10 of part 1 says.
6. **One update more** (10 minutes): install the newest 7-Zip over the old one and record once more as administrator. The version in the file must have changed.

| What the files show | What follows |
| --- | --- |
| Name and version are right, and the version changes with the update | This program goes on the list of tried ones (`Programs` in `internal/windows/decide.go`), and Provaset may say "not affected" for it |
| A program is missing | Its name in Windows is another one. We need that name: right-click it in Settings, Apps, and copy only its title |
| The version is the old one after the update | Provaset must never call it repaired. It gets a note for good |
| The ordinary user sees fewer programs than the administrator | The product says "unknown" for the difference |

**The dear ones need somebody who has them.** For Exchange, SQL Server, SharePoint, Veeam, Office and the others: step 2 on a **test** machine that has the program, then compare the version in the file with the one that the program shows under "About". For SharePoint record twice: after the update, and after its configuration wizard has run. Never on a machine in use without the word of its owner. A Windows Server 2012 R2 works too, with the PowerShell 4 that it brings.

## 9. For an administrator: what a protection program may say

Read this before the script runs on a machine that somebody watches. **Nobody has run it beside a real protection program yet.** What stands here follows from what the script does and from the pages of the makers.

**What the script does in a few seconds.** It asks which account runs it and which groups that account has, which updates are installed, whether Defender runs and how old its data is, whether Secure Boot is on, which ports are open, how the SSH server is set, and which programs of a closed list are installed, also in the lists of the people who are signed in. An intruder asks the same things first. MITRE has a number for it, [Security Software Discovery, T1518.001](https://attack.mitre.org/techniques/T1518/001/).

**What can happen**

- Windows hands every script to the protection program before it runs ([AMSI](https://learn.microsoft.com/en-us/windows/win32/amsi/how-amsi-helps)). It can stop the script. Then you see a red text from Windows and no line of ours.
- A program that watches behaviour can raise an alarm, or cut the machine off from the network.
- With [Script Block Logging](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows?view=powershell-5.1) the whole text of the script stands in the log, event 4104. It holds no secret.

**What to do before**

1. Tell the people who watch the machine: the name of the file, the machine, the account, the time.
2. Write down the hash of the file and compare it on each machine. The script is not signed yet, so the hash is the only thing that says that nobody changed it.

   ```powershell
   Get-FileHash C:\ProvasetTest\Record-Provaset.ps1
   ```

3. If the protection program has to allow it, allow **this one hash**, for example as a [file indicator](https://learn.microsoft.com/en-us/defender-endpoint/indicator-file) in Defender for Endpoint. Never the folder, never PowerShell, and never "all scripts".
4. When a task of Windows runs `Read-ProvasetFacts.ps1`, give the task a limit of 20 minutes ("Stop the task if it runs longer than"). The script begins nothing new after 15 minutes, and it cannot end a question that hangs in Windows itself.

**What it never does.** It changes no setting, starts no program, opens no connection and reads no password. It lowers the priority of its own process. `Read-ProvasetFacts.ps1` writes nothing. `Record-Provaset.ps1` writes one new file, after you said yes. A test looks through both scripts for every command and every method that they use and stops at a new one.
