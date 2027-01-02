# Trying Provaset on your own Windows PC

This page is for the owner of the project. It takes about 20 minutes (our estimate), costs nothing, and gives two small files. **Do it before you [rent a server](WINDOWS_RENTED.md).** It needs no account and no card, and mistakes in the script show here first: its first run on a Windows 11 found one.

**Use only your own PC.** Not one of an employer, a customer or somebody else, and not one with a Windows for schools or for evaluation.

## 1. The steps

You need Windows 11 or Windows 10. To paste a line: copy it here, click into the window, press Ctrl+V, then Enter. Always one line at a time.

1. **Get the script** `Record-Provaset.ps1`. Take it only from the chat with us or from the project's own page on GitHub (`scripts/windows`, open the file, the button with the arrow down at the top right). The browser may ask whether you want to keep such a file. For this one, yes.
2. **Open an ordinary window.** Click Start, type `powershell`, click "Windows PowerShell". Not "(x86)", not "ISE", and not "Run as administrator".
3. **Make the folder.** The second line opens it. Copy the script into it. Do not use the desktop or "Documents": they can be copied to a cloud.

   ```powershell
   mkdir C:\ProvasetTest
   explorer C:\ProvasetTest
   ```

4. **Record as an ordinary user.** The first line tells Windows that you trust this one file. The second one shows what it will read and asks: type `yes`. Then it shows the whole result and asks whether to write it: type `yes` again.

   ```powershell
   Unblock-File C:\ProvasetTest\Record-Provaset.ps1
   powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File C:\ProvasetTest\Record-Provaset.ps1 -Test W1-own-pc -Folder C:\ProvasetTest
   ```

   **Does it end with "Done"? Then go on. If not, stop here** and send us what the table below says. Do not start a script as administrator that has just failed.
5. **Record as administrator.** Click Start, type `powershell`, this time "Run as administrator", then "Yes". Paste these three lines and type `yes` twice again. The first two put the script where other people on this PC cannot change it. Then close both windows.

   ```powershell
   mkdir 'C:\Program Files\ProvasetTest'; copy "$HOME\Downloads\Record-Provaset.ps1" 'C:\Program Files\ProvasetTest\'
   Unblock-File 'C:\Program Files\ProvasetTest\Record-Provaset.ps1'
   powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File 'C:\Program Files\ProvasetTest\Record-Provaset.ps1' -Test W1-own-pc -Folder C:\ProvasetTest
   ```

6. **Look through the two files** in the folder: `provaset-facts-W1-own-pc-standard.json` and `provaset-facts-W1-own-pc-administrator.json`. Right-click, "Open with", Notepad. Press Ctrl+F and search for your name, the name of the PC (the command `hostname` shows it), `@`, `C:\` and `192.168`. "Not found" is right for all of them. If you find one, do not send the file: tell us only the word at the beginning of that line.
7. **Send both files in the chat with us. Do not put them on GitHub** and do not publish them.
8. **When we say that the files are good,** delete the folders `C:\ProvasetTest` and `C:\Program Files\ProvasetTest` and the script in "Downloads". There is nothing else to undo.

| You see | What to do |
| --- | --- |
| `THE SCRIPT STOPPED AND WROTE NOTHING` | Send the line that begins with "Reason". It holds no name and no folder |
| "A rule on this machine limits what PowerShell scripts may do" | **Switch nothing off for us.** Something protects your PC, perhaps [Smart App Control](https://support.microsoft.com/en-us/windows/security/threat-malware-protection/smart-app-control-frequently-asked-questions) of Windows 11. Tell us. The rented server then does this part too |
| The virus scanner stops the script | Leave the scanner on. Tell us what it calls the script |
| Windows speaks of "S mode" | Leave it as it is and tell us |
| "Cannot find path", or the file "does not exist" | The script is not in the folder, or has another name, such as `Record-Provaset (1).ps1` or `.ps1.txt`. Delete it and save it again |
| Both files have `administrator` in the name | Your PC gives you full rights in every window. Send both and say so |
| Both files have `standard` in the name | The window of step 5 was not opened as administrator. Do step 5 again |
| "Read and not kept: 5" or a higher number | Right. Part 2 says what stays on your PC. Each kind of program that was found adds one |
| Anything else | [Part 2 of the main page](WINDOWS_TESTING.md#2-what-the-script-says) has the other messages |

## 2. What we looked at before we allowed this

**What the script can do.** It uses 22 commands of PowerShell, and each of them only reads or shows something. It asks the update service one question: is a restart waiting? One function writes one new file and never over an older one. A test holds this list closed (`scripts/windows/tests/run.ps1`, section 8). It opens no connection to another computer. Nobody can promise that the first run on a real Windows is without an error message.

**What stays on the PC.** Windows may note in its logs that PowerShell ran. PowerShell keeps the lines that you typed in [a history file](https://learn.microsoft.com/en-us/powershell/module/psreadline/about/about_psreadline?view=powershell-5.1), and a small cache file. The update service may start for a moment. The `-ExecutionPolicy` in the line [counts only for that one run](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_execution_policies?view=powershell-5.1).

| In the file | Not in the file |
| --- | --- |
| The release and the exact build of Windows, the edition, the type of processor, the language | Names of people, of the PC, of the network. Serial numbers, product keys, addresses |
| The installed updates of Windows with the day or the time of their installation, and whether a restart is waiting | Documents, pictures, passwords, browser data, mail |
| Some settings and services with "on" or "off", for example remote desktop. The time of this run | **Read and not kept:** which ports are open, when the PC was started last (two answers), how many programs there are (two answers), and which of a short list of programs are installed. The file says only `NotKept` |

**The risk that is left.** Whoever has the file knows which updates the PC has, and so which known flaws are open on it. That helps only somebody who can already reach your PC. To make it smaller, install the waiting updates first. We use the files to answer test W1. They must not become test data of the product or go into the repository.

**The licence.** [Microsoft's terms for Windows 11 on a new PC](https://microsoft.com/content/dam/microsoft/usetm/documents/windows/11/oem-%28pre-installed%29/UseTerms_OEM_Windows_11_English.pdf) grant "the right to install and run one instance of the software on your device". The ban on "commercial, non-profit, or revenue-generating activities" stands only in section 14.d, for a version that is "marked or otherwise intended for a specific or limited use": academic, evaluation, not for resale. This is our reading and no legal advice.

**A protection program stops the script or warns?** Leave it on and send us its words. [Why](WINDOWS_TESTING.md#9-for-an-administrator-what-a-protection-program-may-say).

## 3. What your PC can answer, and what not

**Yes:** does the script work with the PowerShell of Windows, does it get right answers on Windows 11 or 10 (**W1**), what may an ordinary user read, and do the days come out right in a Windows that is not English?

**No:** W1 for a server and its roles, and **W5** (when does the build number change during an update?). They need the [rented server](WINDOWS_RENTED.md). W2 to W4, signing in over the network, never on this PC: they open a door to it.

**Why no second user is needed.** An administrator who opens an ordinary window gets, in [Microsoft's words](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works), a token from which "the administrative Windows privileges and SIDs are removed". The file says `"run.admin_unused"`, so we know which kind it was. The server has a real ordinary user and is the final word.

**What nobody has tried:** all of it. The names of buttons can differ.
