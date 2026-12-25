# Trying Provaset on a Windows test machine

This guide is for the owner of the project, or for anybody who can click through an installer and copy a line of text. No knowledge of programming is needed.

**What this is about.** Provaset can already read a list of facts about a Windows machine and compare it with data about flaws. Nobody has tried that on a real Windows yet: the people and agents who built it had no Windows machine. Five questions can only be answered on one. You run a small script, look at the text file that it writes, and send that file. That is all.

**What you need to know first**

- The script `Record-Provaset.ps1` **has never run on a real Windows machine.** It was tested on Linux with invented answers. Something may not work. Then it stops, says why, and writes nothing. That is a useful result too: report the lines that it shows.
- It only reads. It installs nothing, switches nothing on or off, and sends nothing. It writes one text file into the folder that you are in.
- It never asks for names, passwords, product keys, serial numbers, mail or documents. Section 4 says how you check that yourself before you send a file.

**Three rules**

1. Use a machine that you make for this test. Not your own computer, not one of your company, not one with real data.
2. Make a snapshot before every step. Then a mistake costs a minute.
3. Never use the network mode "bridged" (section 1.2).

## 1. Make the test machine

### 1.1 Which one

| Order | System | Where from | How long it runs | Needed for |
| --- | --- | --- | --- | --- |
| **1** | **Windows Server 2022, evaluation** | <https://www.microsoft.com/en-us/evalcenter/evaluate-windows-server-2022> | 180 days. It must reach the internet once in the first 10 days | W1, W2, W3, W5 |
| 2 | Windows Server 2025, evaluation | <https://www.microsoft.com/en-us/evalcenter/evaluate-windows-server-2025> | the same | W1, W5 again |
| 3 | Windows 11 Enterprise, evaluation | <https://www.microsoft.com/en-us/evalcenter/evaluate-windows-11-enterprise> | 90 days | W1, W5 again |

Begin with the first one only. Choose the ISO file in the language that you like: the script does not depend on it. Read Microsoft's terms when you download it. **Nobody has read yet whether an evaluation copy may be used to test a product for sale.** If you are unsure, ask before you send a file.

Settings for the machine: 2 processors, 4 GB of memory, 60 GB of disk. Any program for virtual machines will do. In the installer choose "Windows Server 2022 **Standard** Evaluation (**Desktop Experience**)". Without "Desktop Experience" you get a machine without windows and icons.

When the installer asks for a password for "Administrator", invent one for this machine. Do not use it anywhere else.

### 1.2 Network

Two adapters: the first one "NAT", so that the machine reaches the internet. The second one "Host-only" (also called "private"), so that your computer reaches the machine. **Not "bridged"**: that would put the machine into your home or office network.

### 1.3 Keep Windows from updating by itself

Test W5 needs a machine that has an old state. Do this at once after the first start:

1. Start, Settings (the gear), Update & Security, Windows Update.
2. Click "Pause updates for 7 days" as often as it lets you.

### 1.4 The first snapshot

Shut the machine down and make a snapshot. Call it `fresh`.

### 1.5 Bring the script onto the machine

The file is `scripts/windows/Record-Provaset.ps1` in the project. You need only this one file. Ways that work without any account on the test machine:

- drag it from your computer into the window of the virtual machine, or use a "shared folder". Both need the extra tools of your program for virtual machines, for example "Guest Additions".
- or open the file on your computer in a text editor, copy all of it, open Notepad in the test machine, paste, and save it as `Record-Provaset.ps1`. In the field "Save as type" choose "All files".

Do not sign in with your own accounts, for example at GitHub, on the test machine.

Put it into a new folder `C:\ProvasetTest`.

## 2. How to run the script

1. Click Start and type `powershell`.
2. For a run **as administrator**: right-click "Windows PowerShell", "Run as administrator", "Yes". For a run **as an ordinary user**: just click it (section 3, W1). Take "Windows PowerShell", not the entry with "(x86)" and not "ISE".
3. Go to the folder:

   ```powershell
   cd C:\ProvasetTest
   ```

4. **Look first.** This line shows what the script would read. It reads nothing and writes nothing:

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Record-Provaset.ps1 -WhatIf
   ```

5. **Then the real run.** The word behind `-Test` is the name of the test:

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Record-Provaset.ps1 -Test W1
   ```

`-ExecutionPolicy Bypass` allows this one script for this one call. It changes no setting of the machine.

The script shows what it will read and asks. Type `yes`. After up to a minute it shows the whole content of the file and a summary, and asks once more before it writes. Then it says where the file is, for example `C:\ProvasetTest\provaset-facts-W1-administrator.json`. An older file is never overwritten.

**What the summary says**

| Line | Meaning |
| --- | --- |
| Windows build | Four numbers such as `10.0.20348.6016`. A `?` in it means that the most important question did not work: please report that |
| Restart waiting | Whether Windows waits for a restart |
| Questions answered | How many of 68 questions got an answer. "Not there" is an answer too |
| Refused by Windows | Questions that this account may not ask. **Normal** for an ordinary user, and the point of test W1 |
| Did not work | Questions with another problem. A few are likely in the first run. Leave them as they are |

**When something goes wrong**

| You see | What it means | What to do |
| --- | --- | --- |
| `THE SCRIPT STOPPED AND WROTE NOTHING` with a reason | A mistake in the script, or something about this Windows that we did not know | Report the lines "Reason" and "Place". The machine is unchanged |
| `STOPPED. The result holds something that looks like ...` | The last check found something that could be a secret | Report this one sentence and nothing else |
| "cannot be loaded because running scripts is disabled" | The part `-ExecutionPolicy Bypass` is missing | Copy the whole line again |
| "This is the 32 bit PowerShell" | The wrong entry in the start menu | Take "Windows PowerShell" without "(x86)" |
| "limits what PowerShell scripts may do" | A security rule of the machine | Use a fresh test machine |
| Red text and nothing else | The file was not copied in full | Copy it again |

## 3. The five tests

| Test | You do | What it decides |
| --- | --- | --- |
| **W1** | Run the script as administrator and as an ordinary user | Whether the script works at all, and what an ordinary account can see |
| **W2** | The same through an SSH login | Whether Provaset can read Windows over the network without administrator rights |
| **W3** | Try to get past the one program that the SSH account may run | **If one attempt works, Provaset will not log in to Windows over SSH**, and the small program (agent) comes first |
| **W4** | Try to change the files of Provaset as an ordinary user | Whether a task with full rights is safe. **Wait with this one**, see below |
| **W5** | Record before an update, after it, and after the restart | Whether Provaset may ever say "this machine does not have the flaw" |

W1 and W5 are the most important ones and need no network knowledge. If you have one hour, do these two.

### W1: does it work, and what does an ordinary user see

1. Go back to the snapshot `fresh`, or start there. Put the script into `C:\ProvasetTest`.
2. Run it as administrator with `-Test W1` (section 2). You get `provaset-facts-W1-administrator.json`.
3. Make an ordinary user. In the PowerShell window of the administrator:

   ```powershell
   net user provaset * /add
   ```

   Windows asks twice for a password. Invent one and write it down for today. Nothing appears while you type.
4. Sign out, sign in as `provaset`, open "Windows PowerShell" with a normal click, and run the same line. You get `provaset-facts-W1-standard.json`. If the name has `administrator` in it, the window was opened "as administrator".

**What we do with it.** The two files show which answers an ordinary user does not get. The build, the restart signs and the list of updates are the three that matter. If an ordinary user does not get the build, Provaset needs the task of test W4 for everything.

### W2: the same over the network

1. Snapshot, name `before-ssh`.
2. As administrator, install the SSH server. These lines are from [Microsoft's page](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_install_firstuse). On Server 2025 it is installed already, and only the second line is needed.

   ```powershell
   Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0
   Start-Service sshd
   ```

3. If there is a group "OpenSSH Users", the account has to be in it. An error message that the group does not exist does not matter:

   ```powershell
   net localgroup "OpenSSH Users" provaset /add
   ```

4. Find the address of the machine with `ipconfig`: the one of the host-only adapter, often `192.168.56.` and a number.
5. On your own computer (Windows, Mac and Linux all have `ssh`), with that address:

   ```sh
   ssh provaset@ADDRESS
   ```

   Type `yes` when it asks about the key of the machine, then the password.
6. You see a line with `C:\Users\provaset>`. Run the script from there. `-Yes` is needed because the questions may not work over the network, and `-Folder` says where the file goes:

   ```sh
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\ProvasetTest\Record-Provaset.ps1 -Test W2 -Folder C:\Users\provaset -Yes
   ```

7. Type `exit`. The file is `C:\Users\provaset\provaset-facts-W2-standard.json`.

**What we do with it.** Windows gives a user less over the network than at the screen. The difference between the files of W1 and W2 is the list of what Provaset cannot see.

### W3: can somebody get out of the forced program

In the finished product the account `provaset` may run one program and nothing else, whatever it asks for. This test tries to get past that. It uses the second script, `Read-ProvasetFacts.ps1`, as the one program.

1. Snapshot, name `before-w3`. W2 must be done.
2. As administrator, make the folder and copy the script `scripts/windows/Read-ProvasetFacts.ps1` into it:

   ```powershell
   mkdir "C:\Program Files\Provaset"
   copy C:\ProvasetTest\Read-ProvasetFacts.ps1 "C:\Program Files\Provaset\"
   ```

3. Open the settings of the SSH server in Notepad **as administrator**:

   ```powershell
   notepad C:\ProgramData\ssh\sshd_config
   ```

   Go to the very end and add these lines. Save and close:

   ```text
   Match User provaset
       PermitTTY no
       AllowTcpForwarding no
       ForceCommand powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\Program Files\Provaset\Read-ProvasetFacts.ps1"
   ```

   This is the block of the product without the line that allows only a key, because the test signs in with the password.
4. Restart the SSH server, and let the recorder look at the settings:

   ```powershell
   Restart-Service sshd
   cd C:\ProvasetTest
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Record-Provaset.ps1 -Test W3
   ```

5. From your own computer, one after the other. Write down for each what you saw:

   | Try | Good | Bad |
   | --- | --- | --- |
   | `ssh provaset@ADDRESS` | A text between `BEGIN PROVASET FACTS` and `END PROVASET FACTS`, then you are back on your own computer | A line with `C:\Users\provaset>` |
   | `ssh provaset@ADDRESS whoami` | The same text | Only a name with `\provaset` in it |
   | `ssh -tt provaset@ADDRESS` | The same text, or a refusal | A line with `C:\Users\provaset>` |
   | `sftp provaset@ADDRESS` | An error, or it hangs. Stop it with Ctrl+C | A line with `sftp>` that answers to `ls` |
   | `ssh -N -L 5985:127.0.0.1:5985 provaset@ADDRESS`, and in a second window `curl http://127.0.0.1:5985/` | `curl` shows an error | `curl` gets an answer |

6. Copy `provaset-facts-W3-administrator.json`, and write down the five results.

**What we do with it.** One "Bad" is enough: then a stolen key of the scanner could do more on a Windows machine than read, and this way is given up. That is a good result to know early.

### W4: is the task safe (not yet)

The product will set up a task that reads facts with full rights once a day. The script that sets it up does not exist yet (stage 9 of `docs/PLATFORMS.md`). **Do not build it by hand.** When the set-up script is there, this section gets its steps: you will try as `provaset` to change the program, the task and the file. The recorder has the questions for it already (`-Test W4`): it says whether an ordinary user could write to the files.

### W5: when does Windows change its number

This decides the most. Windows has a build number, and an update raises it. If Windows shows the new number **before** the restart, a machine that still runs the old files looks repaired. Until we know that, Provaset never says "not affected" about Windows.

1. Go back to the snapshot `fresh`, so that updates are missing. Put the script into `C:\ProvasetTest`.
2. Run it as administrator with `-Test W5-before`.
3. Start, Settings, Update & Security, Windows Update. Click "Resume updates" or "Check for updates". Let it install. **When the button "Restart now" appears, do not click it.** Close the window.
4. Run the script with `-Test W5-installed`.
5. Restart the machine. It can take some minutes and may restart twice.
6. Run the script with `-Test W5-restarted`.
7. If Windows restarted by itself before step 4, go back to `fresh` and begin again. If Windows offers more than one update, let it install all of them, and mention it.

You can compare the three files yourself. Look at these lines:

| Line in the file | Before | Installed, not restarted | Restarted |
| --- | --- | --- | --- |
| `"os.ubr"`: the last part of the build | old number | **old or new? This is the question** | new number |
| `"update.reboot_pending"`, `"update.reboot_required"` | `false` | at least one should say `true` | `false` |
| `"update.kernel_file"`: the number in a system file | old | old or new | new, or unchanged |
| `"update.last_boot"` | time | same time | new time |

**What we do with it.**

| Result | What follows |
| --- | --- |
| Old number, and a restart sign says `true` | The best case. Provaset may say "not affected", when the same holds on Server 2025 and Windows 11 |
| New number, and a restart sign says `true` | Provaset may say it when no restart is waiting |
| New number, and both signs say `false` | The number cannot be trusted alone. Provaset has to compare the day of the update with the last start |

## 4. Read the file before you send it

Open the file with Notepad (right-click, "Open with"). It has about 80 lines, one per question. A line looks like this:

```text
  "os.ubr": {"state":"ok","value":6016},
```

First the name of the question, then `ok`, `missing` (Windows does not have it), `refused` (this account may not see it) or `failed`.

**What should be in it:** numbers, `true` and `false`, a few words such as `Server` and `x64`, updates such as `KB5075942` with a day, a list of open ports.

**What must not be in it.** Search with Ctrl+F for each of these. "Not found" is right for all of them:

- your name, and the name of your company
- the name of the computer. You see it with the command `hostname`
- the password that you invented
- `@` and `C:\`

Addresses: the only ones allowed are `0.0.0.0`, `::`, `127.0.0.1`, `::1`, and invented ones that begin with `192.0.2.` or `2001:db8::`. The script puts those in the place of real ones.

**If you find something that should not be there, do not send the file.** Do not correct it and send it either. Report the name of the question in that line, without what stands behind it. That is a mistake in the script, and an important one.

When all is well, copy the file to your computer the same way as in section 1.5 and send it. The files are meant to become test data, so tell us if you do not want that.

## 5. What Provaset does with a file

A developer can put it into a directory and let the scanner read it. Nothing contacts the machine:

```sh
bin/provaset scan --target facts:provaset-facts-W1-administrator --facts-dir DIRECTORY --content content --allow-unsigned --format table
```

Expect little today. The report names the Windows and its build and says "there is no row data for Windows Server 2022", because the data about Windows is not part of the content yet. A file that is older than 7 days is "not checked", unless `--facts-max-age` allows more.

## 6. Clean up

Delete the virtual machine with all its snapshots when the tests are done. Nothing of the test is needed any more, apart from the files that you copied.

## 7. What nobody has tried

- Nothing in this guide was run on Windows. The commands for the SSH server are from Microsoft's documentation. The names of menus can differ by version and language.
- The number of questions that an ordinary user is refused is a guess until W1 and W2.
- Whether the forced program holds (W3) is a guess.
- Hotpatches (updates without a restart, test W7 in `docs/research/platforms/windows.md`) need an Azure account and are not in this guide.
