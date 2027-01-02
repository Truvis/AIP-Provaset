# The first Windows round on a rented server

This page is for the owner of the project. It is the round W1 and W5 of [WINDOWS_TESTING.md](WINDOWS_TESTING.md) on a Windows Server 2022 that you rent by the hour from Amazon. You get six small text files and send them. **Do [your own PC](WINDOWS_OWN_PC.md) first.**

**Why rented:** the licence of Windows is part of the price, and the terms do not exclude a business use (part 3).

**What it costs:** about 2 to 3 US dollars before tax, when you delete the server within a week. A new customer has 100 dollars of credit, which should pay first. A server that is forgotten costs about 150 dollars a month.

**What it takes:** about two hours of your own work, half a day with the waiting (our estimate). Open the account a day earlier: Amazon may need [up to 24 hours](https://docs.aws.amazon.com/accounts/latest/reference/getting-started.html) to switch it on.

## 1. The round

**You need**

- a PC with Windows 11 or 10. Its program "Remote Desktop Connection" is enough. Not a Mac: Microsoft's program for it, "Windows App", is ["licensed for your personal, non-commercial use"](https://learn.microsoft.com/en-us/legal/windows-app/windows-app-license-terms).
- a payment card and a phone.
- the script `Record-Provaset.ps1` in a new folder with the name `provaset` on your PC.

**Five rules**

- The door to the server is open for **your own address only**: always "My IP", never "Anywhere". Work from home, not from a hotel or a cafe: everybody in the same network has the same address. Leave a VPN off.
- Take only an image from **Amazon itself**. Anybody can publish one with the same name.
- Closing the window does not stop the clock. Only "Stop" and "Terminate" do.
- **Put a note into your calendar now**, for one week from today: "Delete the Amazon server, step 12".
- **Lost, or no time any more? Close the account** (step 12, point 3). You need not delete anything before that.

1. **Open the account** (20 minutes). Use Amazon's [new sign-up page](https://signin.aws.amazon.com/signup?request_type=builderId). The account, the password and the card stay with you: we never need them. Amazon may hold 1 dollar on the card [for 3 to 5 days](https://docs.aws.amazon.com/accounts/latest/reference/sign-in-new.html). That is a check and no payment.

   Then open [AWS Settings](https://settings.aws.com), "Manage security and sign-in", "Register device", and follow [the steps](https://docs.aws.amazon.com/accounts/latest/reference/register-mfa-devices.html). If you signed up with Google, Apple, GitHub or Amazon, switch the second step on there. Whoever gets into this account can spend your money, so a password alone is not enough.

   No "AWS Settings", or a page that speaks of a "root user"? Read "The older kind of account" in part 2.
2. **Find the old image. This costs nothing** (5 minutes). Open the [EC2 page](https://console.aws.amazon.com/ec2/). On the left "AMIs", then change "Owned by me" to "Public images". Click into the search field, choose "Owner alias", "=", `amazon`. Then paste this name into the field and press Enter:

   ```text
   Windows_Server-2022-English-Full-Base-2026.11.11
   ```

   It is from November, so there are updates to install. Amazon will probably take it away [around 8 March 2027](https://docs.aws.amazon.com/ec2/latest/windows-ami-reference/ec2-windows-ami-version-history.html). After that, or if it is not there, stop and tell us. You have paid nothing.
3. **Choose the paid plan with a limit** (10 minutes). In AWS Settings: "Billing", "Upgrade", "Get started", add the card, "Upgrade account", "Set spend limits". Choose a custom limit of **20** dollars, the smallest that there is. Leave the "early cost controls" off: they could stop the server in the middle of the test. The upgrade [cannot be taken back](https://docs.aws.amazon.com/accounts/latest/reference/upgrade-account.html), but it costs nothing by itself. At the limit Amazon ["pauses that project which stops its resources so your costs stay within it"](https://docs.aws.amazon.com/accounts/latest/reference/create-spend-limit.html). **No limit, no server:** if you cannot set one, go to part 2 first.
4. **Start the server** (10 minutes). Select the image of step 2, "Launch instance from image". Fill in only this, and leave the rest:
   - Name: `provaset-test`
   - Instance type: `m7i-flex.large`
   - Key pair: "Create new key pair", name `provaset-test`, type **RSA**, format `.pem`. Your browser saves a file. Keep it for yourself: you get it only once.
   - Network settings: tick "Allow RDP traffic from" and change "Anywhere" to **"My IP"**.

   The line under it must show your address with `/32` at the end. If it shows `0.0.0.0/0`, the whole internet can knock: change it. Then "Launch instance". From now on the clock runs.
5. **Go in** (15 minutes, mostly waiting).
   - On the left "Instances". Wait until the server is "Running" and its status checks have passed. Select it, "Connect", "RDP client", "Get password", "Upload private key file" (the file of step 4), "Decrypt password". Copy the password.
   - "Download remote desktop file", and open that file. The first time, Windows [explains such files](https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remotepc/understanding-security-warnings): allow it. Then it warns about an unknown publisher and shows boxes, all of them off. The address must be the one on Amazon's page. **Tick only "Clipboard"**, never "Drives".
   - "Connect", paste the password (the user is `Administrator`), and say "Yes" to the certificate. You see the desktop of the server.
6. **Bring the script and make a second user** (5 minutes). In the server, right-click Start, "Windows PowerShell (Admin)". Paste the first two lines, one by one. The second one opens an empty folder. On your own PC, right-click `Record-Provaset.ps1`, "Copy". In the open folder of the server, right-click, "Paste".

   ```powershell
   mkdir C:\ProvasetTest
   explorer C:\ProvasetTest
   ```

   Then these three. The second one puts a copy for the administrator where the new user cannot change it. The last one asks twice for a new password: 8 to 14 characters with a capital letter, a small letter and a digit, and without the word `provaset`. You see nothing while you type.

   ```powershell
   Unblock-File C:\ProvasetTest\Record-Provaset.ps1
   mkdir 'C:\Program Files\ProvasetTest'; copy C:\ProvasetTest\Record-Provaset.ps1 'C:\Program Files\ProvasetTest\'
   net user provaset * /add
   ```

7. **Record "before"** (10 minutes). One by one: the first line records as administrator. The second one asks for the password of `provaset` and records as an ordinary user in a new window. Each asks two questions: type `yes`. Close the new window when it says "Done".

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File 'C:\Program Files\ProvasetTest\Record-Provaset.ps1' -Test W5-before -Folder C:\ProvasetTest
   runas /user:provaset "powershell.exe -NoExit -NoProfile -ExecutionPolicy RemoteSigned -File C:\ProvasetTest\Record-Provaset.ps1 -Test W5-before -Folder C:\ProvasetTest"
   ```

   The line "Windows build" of the summary should say `10.0.20348.5870`. If its last number is `6019` or higher, the image is too new: tell us.

   In the open folder of the server are two new files. Select them, "Copy", and "Paste" them into the folder `provaset` on your PC. **Look through them as [part 3 of the main page](WINDOWS_TESTING.md#3-look-through-a-file-before-you-send-it) says, send them in the chat with us (not on GitHub), and wait for our answer.** Search for `EC2AMAZ` and `172.31.` too: neither may be there.

   **While you wait, stop the clock:** on Amazon's page "Instances", select the server, "Instance state", "Stop instance". Now only its disk costs money, about 10 cents a day. To go on: "Start instance", then step 5 again with a **new** remote desktop file, because the address is a new one. The password stays.
8. **Install the updates** (1 to 2 hours of waiting). Start this only when you have time for step 9 on the same day. In the server: Start, Settings, Update & Security, Windows Update, "Check for updates". The words "Some settings are managed by your organization" are [normal there](https://docs.aws.amazon.com/ec2/latest/windows-ami-reference/windows-ami-versions.html). When there is a button "Install now", click it. Wait until **every** line is finished or says that it waits for a restart. **Do not click "Restart now", and do not use "Stop", "Reboot" or "Create image" on Amazon's page**: each of them restarts Windows and spoils the test. You may close the remote window and come back.
9. **Record "installed"** (10 minutes). The same two lines with another name, one by one. If the window of step 6 is closed, open it again as there. Then copy the two new files to your PC. If the summary shows "PLEASE NOTE", do what it says before you go on: after the restart nobody can bring this moment back.

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File 'C:\Program Files\ProvasetTest\Record-Provaset.ps1' -Test W5-installed -Folder C:\ProvasetTest
   runas /user:provaset "powershell.exe -NoExit -NoProfile -ExecutionPolicy RemoteSigned -File C:\ProvasetTest\Record-Provaset.ps1 -Test W5-installed -Folder C:\ProvasetTest"
   ```

10. **Restart** (10 to 30 minutes of waiting). In the server click "Restart now". The window closes. Try the same remote desktop file again after ten minutes, and every five minutes after that. If Windows offers more updates, leave them.
11. **Record "restarted" and send** (20 minutes). Open the window as in step 6. The line "Windows build" must now end with a higher number than in step 7. If it does not, tell us before you go on.

    ```powershell
    powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File 'C:\Program Files\ProvasetTest\Record-Provaset.ps1' -Test W5-restarted -Folder C:\ProvasetTest
    runas /user:provaset "powershell.exe -NoExit -NoProfile -ExecutionPolicy RemoteSigned -File C:\ProvasetTest\Record-Provaset.ps1 -Test W5-restarted -Folder C:\ProvasetTest"
    ```

    Copy the last two files. Look through the four new ones and send all six in the chat. Then **stop** the server as in step 7, and wait for our answer.
12. **Delete everything** (15 minutes). **Before that**, if you have one more hour: test [W6](WINDOWS_TESTING.md#8-w6-does-it-find-the-programs) needs this server too. When we have said that the files are good, and one week after the start at the latest:
    1. "Instances", select the server, "Instance state", ["Terminate (delete) instance"](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/terminating-instances.html). Wait until it says "Terminated". It stays in the list for a short while.
    2. On the left, open "Volumes", "Snapshots" and "Elastic IPs" one after the other. **All three lists must be empty.** If one is not, select the line, "Actions", and delete or release it.
    3. **Keep the account if you want to do Windows Server 2025 later**: without a server and a disk it costs nothing, and after closing it you cannot open another one with the same e-mail address. Otherwise [close it](https://docs.aws.amazon.com/accounts/latest/reference/close-account-new-experience.html): in AWS Settings choose the project, "Close project", and then "Project", "Actions", "Close management account". Has the limit paused the project? Then first "Billing", the pencil, "Remove limit".
    4. Delete the `.pem` file and the remote desktop files on your PC.
    5. **Look twice more at "Billing"**: the next day, when the amount must stand still, and at the beginning of the next month. The last bill [comes only then](https://docs.aws.amazon.com/accounts/latest/reference/close-project.html).

**Something went wrong?** Delete the server (step 12, points 1 and 2) and begin with step 4. That costs about one dollar. Snapshots do not help here: at Amazon they keep only the disk, not the running Windows.

## 2. When something is different

**The older kind of account.** Amazon gives the new kind only ["to a limited number of customers"](https://docs.aws.amazon.com/cost-management/latest/userguide/bcm-lite-cost-management.html) so far. The older one ([sign-up](https://signin.aws.amazon.com/signup?request_type=register)) works too, but [has no limit](https://docs.aws.amazon.com/accounts/latest/reference/sign-up-for-aws.html) that stops anything. **Your note in the calendar is then the only brake.** What is different:

- Choose the "Paid plan", and the support plan "Basic". The others cost money every month.
- Switch on the second step for signing in ("MFA"). Amazon [asks for it](https://docs.aws.amazon.com/IAM/latest/UserGuide/enable-mfa-for-root.html).
- In place of step 3, make a [budget](https://docs.aws.amazon.com/cost-management/latest/userguide/create-cost-budget.html) of 5 dollars a month that sends you a mail. It only warns.
- Choose a region at the top right, the nearest one, before step 2, and stay in it. A server in another region is not in the list, but it costs.
- To [close it](https://docs.aws.amazon.com/accounts/latest/reference/manage-acct-closing.html): your account name at the top right, "Account", "Close account".

The messages of the script are in [part 2 of the main page](WINDOWS_TESTING.md#2-what-the-script-says).

| You see | What to do |
| --- | --- |
| "Launch instance" ends with an error | "Insufficient capacity": try again [after some minutes](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/troubleshooting-launch.html). `m7i-flex.large` is not offered: take `t3.large`. A limit, or an account that is still being checked: wait a day, then tell us. Without a server in the list nothing costs |
| The remote window does not open, or not any more | Mostly your own address has changed, for example overnight. "Instances", the server, "Security", click the security group, "Edit inbound rules", source "My IP" again, "Save rules". Never "Anywhere". After a "Stop" you also need a new remote desktop file |
| "Get password" is not available yet, or "Your credentials did not work" | Wait some minutes after the start. Copy the password again, without a blank at the end. The user is `Administrator` |
| No box "Clipboard", or "Paste" is grey in the server | Close the window. Start the program "Remote Desktop Connection" itself, "Show Options", type the address of the server and the user `Administrator`. Under "Local Resources" tick only "Clipboard" |
| Windows has restarted by itself in step 8 or 9 | Delete the server and begin with step 4 |
| A mail that 50, 75 or 90 percent of the limit are used | You have forgotten something. Step 12 |

Copy no passwords of your own while the remote window is open: the server can read the clipboard. Never sign in there with an account of your own.

**Defender stops the script or warns.** Leave it on and send us a picture. [Why it can happen](WINDOWS_TESTING.md#9-for-an-administrator-what-a-protection-program-may-say).

## 3. Why Amazon EC2

Read again on 26 December 2026. This is our reading and no legal advice. No sentence says "you may test a product for sale here". The terms list what is forbidden, and this is not in the list.

The [AWS Service Terms](https://aws.amazon.com/service-terms/), "Last Updated: December 4, 2026":

- 5.1.1: "The Microsoft Software is neither sold nor distributed to you, and you may use it solely in conjunction with the Services." It also forbids taking the software apart, asking Microsoft for support, and uses such as aircraft or life support. **Nothing in it excludes a commercial use, a test or an own program.**
- 5.1.2, about reselling, speaks of the case that "you have supplemented the Microsoft Instance with your own applications". So own programs are expected.
- 1.4: "you are responsible for maintaining licenses and adhering to the license terms of any software you run". That is our script, and it is ours.
- 1.1: "You may not transfer outside the Services any software (including related documentation) you obtain from us or third party licensors". So copy only the six files out of the server, nothing of Windows.

**Why not stay in the free plan?** There Amazon cannot charge you at all. But its [terms](https://aws.amazon.com/free/terms/) say: "Free Plan accounts are provided for evaluation purposes and should not be used for processing sensitive data." That probably means trying out Amazon, and it does not forbid business. It is still the word that we want to get away from.

**The others.** [Lightsail](https://docs.aws.amazon.com/lightsail/latest/userguide/compare-options-choose-lightsail-instance-image.html) of Amazon has the same terms (51.2) but shows no date of the image. [Azure](https://www.microsoft.com/licensing/terms/product/MicrosoftAzure/MCA) gives a "limited license to use the software only within the Microsoft Azure Service", and [Google](https://cloud.google.com/terms/service-terms/microsoft) has no word against business either. At both we found the way to an old image only [with commands](https://learn.microsoft.com/en-us/azure/virtual-machines/windows/cli-ps-findimage).

**How we came to 2 to 3 dollars.** The [server](https://aws.amazon.com/ec2/pricing/on-demand/) costs 0.18 to 0.21 dollars an hour, depending on the region that Amazon chooses for your country (0.189 in Stockholm, 0.183 in Ohio), and its [address](https://aws.amazon.com/vpc/pricing/) 0.005. Eight hours are about 1.60. A [disk](https://aws.amazon.com/ebs/pricing/) of 30 GB costs 0.60 to 0.80 a week. The [credit](https://aws.amazon.com/free/free-tier-faqs/) is only for people who never had an account at Amazon's cloud before. The limit counts before tax and [does not look at the credit](https://docs.aws.amazon.com/accounts/latest/reference/create-spend-limit.html).

**Why the image is right for W5.** Amazon [installs all updates](https://docs.aws.amazon.com/ec2/latest/windows-ami-reference/windows-ami-configuration.html) of its month, restarts "until there are no pending updates", and switches the automatic updates off. The numbers of step 7 are from [Microsoft's list](https://learn.microsoft.com/en-us/windows/release-health/windows-server-release-info).

## 4. What we have not tried

- We have no account at Amazon and have clicked none of this. The names of buttons can differ, and all times are estimates.
- Expected, and not proven: that an account of the new kind starts an image of last month, that the credit also pays the part of the price that is for Windows, that a disk of 30 GB has room for the update, and that `runas` gives the same rights as signing in at the screen.
