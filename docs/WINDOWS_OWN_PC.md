# Trying Provaset on your own Windows PC

This page is for the owner of the project. It takes about 20 minutes (our estimate), costs nothing, and gives two small files. **Do it before the round on a rented server** ([WINDOWS_RENTED.md](WINDOWS_RENTED.md)): the script has never run on a real Windows, and a mistake in it shows here before you pay for hours.

**Is it safe on a PC with private things on it?** We think so, for this one step. The script reads and changes no setting, and it writes one new file for each run. Part 2 says how we know that, and what stays behind.

**Do not do it** on a PC that belongs to an employer or a customer, and not on the PC of somebody else.

## 1. The steps

You need Windows 11 or Windows 10, and the script `Record-Provaset.ps1` from the same place as this page.

1. **Open an ordinary window.** Click Start, type `powershell`, click "Windows PowerShell". Not "(x86)", and not "Run as administrator".
2. **Make the folder.** Paste the two lines one by one. The second one opens the empty folder: copy the script `Record-Provaset.ps1` into it. Do not use the desktop or "Documents": they can be copied to a cloud.

   ```powershell
   mkdir C:\ProvasetTest
   explorer C:\ProvasetTest
   ```

3. **Record as an ordinary user.** Paste the two lines one by one. The first one tells Windows that you trust this one file. The second one shows what it will read and asks two questions: type `yes`.

   ```powershell
   Unblock-File C:\ProvasetTest\Record-Provaset.ps1
   powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File C:\ProvasetTest\Record-Provaset.ps1 -Test W1-own-pc -Folder C:\ProvasetTest
   ```

4. **Record as administrator.** Click Start, type `powershell`, and this time "Run as administrator", then "Yes". Paste this line and type `yes` twice again.

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File C:\ProvasetTest\Record-Provaset.ps1 -Test W1-own-pc -Folder C:\ProvasetTest
   ```

5. **Look through the two files** in `C:\ProvasetTest` with Notepad: `provaset-facts-W1-own-pc-standard.json` and `provaset-facts-W1-own-pc-administrator.json`. [Part 3 of the other page](WINDOWS_TESTING.md#3-look-through-a-file-before-you-send-it) says what to search for. Search for your street, your family and your e-mail address too. Nothing of that may be there.
6. **Send both files** where you got this page.
7. **When we say that the files are good,** delete the folder `C:\ProvasetTest`. There is nothing else to undo.

**Something looks wrong?** The table in [part 2 of the other page](WINDOWS_TESTING.md#2-what-the-script-says) has the messages. If your virus scanner stops the script, do not switch the scanner off. Tell us what it calls the script.

| You see | What it means |
| --- | --- |
| Both files have `administrator` in the name | Your PC gives you full rights in every window. Send both and say so |
| Both files have `standard` in the name | The window of step 4 was not opened as administrator. Do step 4 again |
| "Read and not kept: 5" | Right. Part 2 says which five |

## 2. What we looked at before we allowed this

**What the script can do.** It uses 19 commands of PowerShell, and each of them only reads or shows something. The only object of the update service that it opens is asked one question: is a restart waiting? One function writes one new file and never over an older one. A test holds this list closed: a new command in the script fails it until somebody has looked (`scripts/windows/tests/run.ps1`, section 8). It opens no connection to another computer. What nobody can promise is that the first run on a real Windows is without an error message.

**What stays on the PC.** Windows may note in its logs that PowerShell ran, and with which line. PowerShell keeps the lines that you typed in [a history file](https://learn.microsoft.com/en-us/powershell/module/psreadline/about/about_psreadline?view=powershell-5.1), and a small cache file. The update service may start for a moment. None of this holds anything about you that Windows did not know. The `-ExecutionPolicy` in the line [counts only for that one run](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_execution_policies?view=powershell-5.1) and is not stored.

**What the files tell about your PC**

| In the file | Not in the file |
| --- | --- |
| The release and the exact build of Windows, the edition, the type of processor | Names of people, of the PC, of the network. Serial numbers, product keys, addresses |
| The installed updates of Windows with the day or the time of their installation, and whether a restart is waiting | Which programs you have, and how many |
| The language of Windows | Which ports are open. On a private PC that can show which programs run |
| Some settings and services with "on" or "off", for example remote desktop | When the PC was started last |
| Whether an account may read something | Documents, pictures, passwords, browser data, mail |

The script reads the open ports, the time of the last start (two answers) and the number of programs (two answers). The file says only `NotKept`: this account may read it, and we do not need the rest.

**The risk that is left.** Whoever has the file knows which updates of Windows the PC has, and so which known flaws are open on it. That helps only somebody who can already reach your PC. Install the waiting updates first if you want to make it smaller. Send the files only to the place where you got this page, and do not publish them. We use them to answer test W1. They must not become test data of the product, and they do not belong into the repository.

**The licence.** Windows on a PC that you bought has no rule against it that we found. [Microsoft's terms for Windows 11 on a new PC](https://microsoft.com/content/dam/microsoft/usetm/documents/windows/11/oem-%28pre-installed%29/UseTerms_OEM_Windows_11_English.pdf) grant "the right to install and run one instance of the software on your device (the licensed device), for use by one person at a time". The words "commercial, non-profit, or revenue-generating" stand only in section 14.d, about versions that are "marked or otherwise intended for a specific or limited use": academic, evaluation, not for resale. So an evaluation copy or a school licence is no right PC for this. This is our reading and no legal advice.

## 3. What your PC can answer, and what not

| Question | Your own PC |
| --- | --- |
| **W1 for Windows 11 or 10**: does the script get right answers, and what may an ordinary user read? | Yes. This is the reason for the page |
| Does the script work at all with the PowerShell that is part of Windows? | Yes, and that helps the rented round too |
| Do the days of the updates come out right in a Windows that is not English? | Yes, if yours is not |
| W1 while a restart is waiting | Only if one is waiting by chance. Do not wait for it |
| W1 for a server, and roles such as "web" or "domain" | No. It needs a server |
| **W5**: when does the build number change during an update? | No. It needs the hour between the update and the restart, and a machine on which nothing else happens |
| W2 to W4: signing in over the network | No, and never on this PC. They open a door to it |

**Why no second user is needed.** An administrator who opens an ordinary window gets, in [Microsoft's words](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works), a token with "the same user-specific information as the administrator access token, but the administrative Windows privileges and SIDs are removed". So Windows treats what we read as it does for an ordinary user, with one small doubt: things that this very user has made are open to it. We read none of those. The file says `"run.admin_unused": true`, so we know which kind it was. The round on the server has a real ordinary user and is the final word.

**What nobody has tried:** all of it. The names of buttons can differ.
