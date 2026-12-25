# The first Windows round on a rented server

This page is for the owner of the project. It is the round W1 and W5 of [WINDOWS_TESTING.md](WINDOWS_TESTING.md) on a Windows Server 2022 that you rent by the hour from Amazon. You need no VirtualBox, no ISO file and no evaluation copy. You get six small text files and send them.

**Why rented:** the licence of Windows is part of the price, and the terms that you accept do not exclude a business use. Part 3 has the sentences, and why it is Amazon EC2 and not Azure, Google or Lightsail.

**What it costs:** about 2 to 3 US dollars before tax, when you delete the server within a week. A new customer gets [100 dollars of credit](https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/free-tier-plans.html), which pays first. A server that is forgotten costs about 150 dollars a month, so step 1 sets a limit and step 12 deletes everything.

**What it takes:** about two hours of your own work and about half a day with the waiting (our estimate). Do [your own PC](WINDOWS_OWN_PC.md) first: it is free and shows mistakes in the script.

## 1. The round

**You need** a computer (Windows has the program "Remote Desktop Connection", for a Mac there is "Windows App" in the App Store), a payment card, and the script `Record-Provaset.ps1` alone in a new folder with the name `provaset`.

**Four rules.**

- The door to the server is open for **your own address only**: always "My IP", never "Anywhere".
- Take only an image from **Amazon itself**. Anybody can publish one with the same name.
- Closing the window does not stop the clock. Only "Stop" and "Terminate" do.
- **Put a note into your calendar now**, for one week from today: "Delete the Amazon server, step 12".

1. **Account and limit** (20 minutes). Open Amazon's [sign-up page](https://signin.aws.amazon.com/signup?request_type=builderId). The account, the password and the card are yours. We never need them. Then open [AWS Settings](https://settings.aws.com), "Billing", "Upgrade", "Get started", add the card, "Upgrade account", and at the end "Set spend limits": a custom limit of **20** dollars ([Amazon's steps](https://docs.aws.amazon.com/accounts/latest/reference/upgrade-account.html)). When the limit is reached, Amazon ["pauses that project which stops its resources so your costs stay within it"](https://docs.aws.amazon.com/accounts/latest/reference/create-spend-limit.html). Your pages look different, or there is no "spend limit"? Part 2, first line, before you go on.
2. **Find an old image. This costs nothing** (5 minutes). Open the [EC2 page](https://console.aws.amazon.com/ec2/). On the left "AMIs", then change "Owned by me" to "Public images". In the search field choose "Owner alias", "=", `amazon`. Add `Windows_Server-2022-English-Full-Base` as the name. Each name ends with a date.

   Microsoft's update day is the second Tuesday of a month: 8 December 2026, 12 January, 9 February 2027. **The date of your image must be before the last update day.** Then there is an update to install. Until 11 January 2027 that is `2026.11.11`, and not `2026.12.09` or `2026.12.10`. Afterwards one from December is right. Nothing old enough in the list? Stop here and tell us. You have paid nothing.
3. **Start the server** (10 minutes). Select the image, "Launch instance from image" (the button can have a slightly different name). Fill in only this, and leave the rest:
   - Name: `provaset-test`
   - Instance type: `m7i-flex.large`
   - Key pair: "Create new key pair", name `provaset-test`, type **RSA**, format `.pem`. Your browser saves a file. Keep it: you get it only once.
   - Network settings: tick "Allow RDP traffic from" and change "Anywhere" to **"My IP"**.

   The line under it must show your address with `/32` at the end. If it shows `0.0.0.0/0`, the whole internet can knock: change it. Then "Launch instance". From now on the clock runs.
4. **Go in** (15 minutes, mostly waiting). On the left "Instances". Wait until the server is "Running" and its status checks have passed. Select it, "Connect", "RDP client", "Get password", "Upload private key file" (the file of step 3), "Decrypt password". Copy the password. Then "Download remote desktop file" and open that file. Windows warns about an unknown publisher and shows boxes, [all of them off](https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remotepc/understanding-security-warnings). **Tick only "Clipboard"**, never "Drives". Connect, paste the password, and say "Yes" to the certificate. You see the desktop of the server.
5. **Bring the script and make a second user** (5 minutes). In the server, right-click Start, "Windows PowerShell (Admin)". Paste the first two lines, one by one. The second one opens an empty folder. On your own computer, right-click `Record-Provaset.ps1`, "Copy". In the open folder of the server, right-click, "Paste".

   ```powershell
   mkdir C:\ProvasetTest
   explorer C:\ProvasetTest
   ```

   Then these two. The last one asks twice for a new password: 8 to 14 characters with a capital letter, a small letter and a digit, and without the word `provaset`. You see nothing while you type.

   ```powershell
   Unblock-File C:\ProvasetTest\Record-Provaset.ps1
   net user provaset * /add
   ```

6. **Record "before"** (10 minutes). One by one: the first line records as administrator. The second one asks for the password of `provaset` and records as an ordinary user in a new window. Each asks two questions: type `yes`. Close the new window when it says "Done".

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File C:\ProvasetTest\Record-Provaset.ps1 -Test W5-before -Folder C:\ProvasetTest
   runas /user:provaset "powershell.exe -NoExit -NoProfile -ExecutionPolicy RemoteSigned -File C:\ProvasetTest\Record-Provaset.ps1 -Test W5-before -Folder C:\ProvasetTest"
   ```

   **Is the image old enough?** The summary has a line "Windows build", such as `10.0.20348.5870`. Its last number must be smaller than the newest one in [Microsoft's list](https://learn.microsoft.com/en-us/windows/release-health/windows-server-release-info) under "Windows Server 2022". If it is the same, delete the server (step 12, points 1 and 2) and begin again with an older image.

   In the open folder of the server are two new files. Select them, "Copy", and "Paste" them into the folder `provaset` on your computer. **Look through them as [part 3 of the other page](WINDOWS_TESTING.md#3-look-through-a-file-before-you-send-it) says, send them where you got this page, and wait for our answer.** Search for `EC2AMAZ` and `172.31.` too: neither may be there.

   **While you wait, stop the clock:** on Amazon's page "Instances", select the server, "Instance state", "Stop instance". Now only its disk costs money, about 10 cents a day. To go on: "Start instance", then step 4 again with a **new** remote desktop file, because the address is a new one. The password stays.
7. **Install the updates** (1 to 2 hours of waiting). In the server: Start, Settings, Update & Security, Windows Update, "Check for updates". The words "Some settings are managed by your organization" are [normal there](https://docs.aws.amazon.com/ec2/latest/windows-ami-reference/windows-ami-versions.html). When there is a button "Install now", click it. Wait until **every** line is finished or says that it waits for a restart. **Do not click "Restart now", and do not use "Stop", "Reboot" or "Create image" on Amazon's page**: each of them restarts Windows and spoils the test. You may close the remote window and come back.
8. **Record "installed"** (10 minutes). The same two lines with another name, one by one. If the window of step 5 is closed, open it again as there. Then copy the two new files to your computer. If the summary shows "PLEASE NOTE", do what it says before you go on: after the restart nobody can bring this moment back.

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File C:\ProvasetTest\Record-Provaset.ps1 -Test W5-installed -Folder C:\ProvasetTest
   runas /user:provaset "powershell.exe -NoExit -NoProfile -ExecutionPolicy RemoteSigned -File C:\ProvasetTest\Record-Provaset.ps1 -Test W5-installed -Folder C:\ProvasetTest"
   ```

9. **Restart** (10 to 30 minutes of waiting). In the server click "Restart now". The window closes. Try the same remote desktop file again after ten minutes, and every five minutes after that. If Windows offers more updates, leave them.
10. **Record "restarted"** (10 minutes). Open the window as in step 5. The line "Windows build" must now end with a higher number than in step 6. If it does not, tell us before you go on.

    ```powershell
    powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File C:\ProvasetTest\Record-Provaset.ps1 -Test W5-restarted -Folder C:\ProvasetTest
    runas /user:provaset "powershell.exe -NoExit -NoProfile -ExecutionPolicy RemoteSigned -File C:\ProvasetTest\Record-Provaset.ps1 -Test W5-restarted -Folder C:\ProvasetTest"
    ```

11. **Look and send** (10 minutes). Copy the last two files. In the folder `provaset` on your computer are now six. Look through the four new ones and send all six. Then **stop** the server as in step 6, and wait for our answer.
12. **Delete everything, and check that nothing costs any more** (15 minutes). When we have said that the files are good, and one week after the start at the latest:
    1. "Instances", select the server, "Instance state", ["Terminate (delete) instance"](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/terminating-instances.html). Wait until it says "Terminated". It stays in the list for a short while.
    2. On the left, open "Volumes", "Snapshots" and "Elastic IPs" one after the other. **All three lists must be empty.** If one is not, select the line, "Actions", and delete or release it.
    3. Close the account, if you do not need it for the next Windows. In AWS Settings choose the project, "Close project", and then "Project", "Actions", "Close management account". Amazon writes that you have to do both ["to make sure you are no longer charged"](https://docs.aws.amazon.com/accounts/latest/reference/close-account-new-experience.html). A project that the limit has paused can be closed only after you have removed the limit.
    4. Delete the `.pem` file and the remote desktop files on your computer.
    5. **Look twice more at "Billing"**: the next day, when the amount must stand still, and at the beginning of the next month. A last bill for the hours that you used [can still come then](https://docs.aws.amazon.com/accounts/latest/reference/close-project.html).

**Why no snapshots?** In VirtualBox a snapshot keeps the running Windows. At Amazon it keeps only the disk, so the moment "installed, not restarted" cannot be kept: a server made from it starts anew, and that is the restart. The state "before" needs none: the same old image gives it again. When something goes wrong, delete the server (step 12, points 1 and 2) and begin with step 3. That costs about one dollar.

## 2. When something is different

The messages of the script are in [part 2 of the other page](WINDOWS_TESTING.md#2-what-the-script-says).

| You see | What to do |
| --- | --- |
| No "spend limit", or a page that asks for a "root user" | You have the older kind of account. Amazon [does not offer the limit there](https://docs.aws.amazon.com/accounts/latest/reference/sign-up-for-aws.html). Then choose the "Paid plan", and make a [budget](https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-create.html) of 20 dollars that sends you a mail. **It only warns and stops nothing**, so the note in the calendar is your limit. You also choose a region at the top right: take the nearest one and stay in it |
| Amazon offers a "Free plan" that ["ensures you won't incur any charges"](https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/free-tier-plans.html) | Tempting, but its [terms](https://aws.amazon.com/free/terms/) say: "Free Plan accounts are provided for evaluation purposes". That probably means trying out Amazon. It is still the word that we want to get away from. With the paid plan the credit pays first too |
| The remote window does not open, or not any more | Mostly your own address has changed, for example overnight or because a VPN was switched on or off. "Instances", the server, "Security", click the security group, "Edit inbound rules", source "My IP" again, "Save rules". Never "Anywhere". After a "Stop" you also need a new remote desktop file |
| "Get password" says that it is not available yet | Wait: Amazon needs some minutes after the start |
| "Paste" is grey in the server | The box "Clipboard" was not ticked. Close the window, open the file again and tick it. Files up to 2 GB [can be copied that way](https://learn.microsoft.com/en-us/troubleshoot/windows-server/remote/copying-2-gb-file-by-clipboard-redirection-fails) |
| `m7i-flex.large` is not offered | Take `t3.large`. Do not go below 4 GB of memory: the update takes for ever |
| Windows has restarted by itself in step 7 or 8 | Delete the server and begin with step 3 |
| A mail that 50, 75 or 90 percent of the limit are used | You have forgotten something. Step 12 |

**What a beginner gets wrong most often**

- **Remote desktop open to the whole internet.** Amazon's form begins with ["all IP addresses"](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-launch-parameters.html). Programs search the internet for such doors all day and try passwords, and this server is out of date on purpose.
- **Thinking that a closed window is a stopped server.** It runs and costs until "Stop".
- **Thinking that a stopped server is free.** The disk costs until "Terminate".
- **Giving the server the own disk.** The box "Drives" lets the server read your files. The clipboard is enough. Do not copy passwords while the window is open.
- **Signing in with own accounts on the server.** There is no reason to, not even for the updates.

## 3. Why Amazon EC2

Read on 25 December 2026. Prices are US dollars per hour with Windows, without tax, disk and address.

| | Terms for Microsoft's software | An old image, visible before you pay | Price of the smallest size that works (4 GB) | For this test |
| --- | --- | --- | --- | --- |
| **[Amazon EC2](https://aws.amazon.com/service-terms/)** | No word against business, tests or own programs | **Yes.** The date is in the name. Each image is public [for three months](https://docs.aws.amazon.com/ec2/latest/windows-ami-reference/windows-ami-versions.html) | 0.064 in Ireland, 0.060 in Ohio (`t3.medium`). We take 8 GB for 0.194 and 0.183: faster, and no surcharge for a busy processor | **Chosen** |
| [Amazon Lightsail](https://aws.amazon.com/lightsail/pricing/) | The same: section 51.2 points to those of EC2 | No. The [choice](https://docs.aws.amazon.com/lightsail/latest/userguide/compare-options-choose-lightsail-instance-image.html) is "Windows Server 2022" without a date | 40 a month at most, by the hour | Simpler, but W5 would be luck |
| [Azure](https://www.microsoft.com/licensing/terms/product/MicrosoftAzure/MCA) | A "limited license to use the software only within the Microsoft Azure Service". No word against business | Hard. An older version is chosen [with commands](https://learn.microsoft.com/en-us/azure/virtual-machines/windows/cli-ps-findimage), and the known images of Server 2022 [are being closed at the end of 2026](https://techcommunity.microsoft.com/blog/azurecompute/incoming-changes-for-window-server-2022-marketplace-image-users/4262423) | 0.056 in West Europe (`B2s`) | Good terms, too many commands. Later for test W7 (hotpatch) |
| [Google Compute Engine](https://cloud.google.com/terms/service-terms/microsoft) | No word against business. You answer directly to Microsoft for a breach | Hard. Old images are [hidden and need a command](https://docs.cloud.google.com/compute/docs/images/image-management-best-practices) | About 0.126 in Iowa (`e2-medium`, 0.034 and [0.046 for each processor](https://cloud.google.com/compute/disks-image-pricing)) | Its free trial [excludes Windows](https://docs.cloud.google.com/free/docs/free-cloud-features) |

**The sentences that decide**, from the [AWS Service Terms](https://aws.amazon.com/service-terms/), "Last Updated: December 4, 2026":

- 5.1.1: "The Microsoft Software is neither sold nor distributed to you, and you may use it solely in conjunction with the Services." "You may not transfer or use the Microsoft Software outside the Services." The rest of the list forbids taking it apart, removing notices, asking Microsoft for support, and "High Risk Use" such as aircraft or life support. **Nothing in it excludes a commercial use, a test or an own program.**
- 5.1.2 speaks of the case that "you have supplemented the Microsoft Instance with your own applications". So own programs are expected.
- 1.4: "you are responsible for maintaining licenses and adhering to the license terms of any software you run". That is our script, and it is ours.
- 1.1: "You may not transfer outside the Services any software (including related documentation) you obtain from us or third party licensors". So copy only the six files out of the server, nothing of Windows.
- The [AWS Customer Agreement](https://aws.amazon.com/agreement/), 6.4, forbids reselling the service, taking it apart and getting around its fees. We do none of that.
- "The license for Windows Server is included in the price of your Windows instance" ([Amazon's guide](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/connecting_to_windows_instance.html)).

This is our reading and no legal advice. No sentence says in so many words "you may test a product for sale here". The terms list what is forbidden, and this is not in the list.

**How we came to 2 to 3 dollars** (Ireland): 8 hours of the server at 0.194 and of its address at 0.005 are 1.59. A disk of 30 GB for a week, at 0.088 for each GB and month, is 0.62. A whole month without a break would be 145 and 2.64. The prices of [the server](https://aws.amazon.com/ec2/pricing/on-demand/), [the disk](https://aws.amazon.com/ebs/pricing/) and [the address](https://aws.amazon.com/vpc/pricing/) are Amazon's.

**Why the image is right for W5.** Amazon [installs all updates](https://docs.aws.amazon.com/ec2/latest/windows-ami-reference/windows-ami-configuration.html) of its month, restarts "until there are no pending updates", and then switches the automatic updates off. So the start is clean, and nothing is installed behind your back.

## 4. What we have not tried

- We have no account at Amazon and have clicked none of this. The steps come from Amazon's and Microsoft's pages. The names of buttons can differ, and all times are estimates.
- Amazon gives the account with the spend limit ["to a limited number of customers"](https://docs.aws.amazon.com/cost-management/latest/userguide/bcm-lite-cost-management.html) so far. Its [rules for these accounts](https://docs.aws.amazon.com/accounts/latest/reference/scps-and-rcps-for-projects.html) do not speak against older images. Whether one starts, step 3 shows.
- The images of October and November should stay public until about February and March 2027. Amazon names the day for each month on [its list](https://docs.aws.amazon.com/ec2/latest/windows-ami-reference/ec2-windows-ami-version-history.html).
- That the credit of a new customer also pays the part of the price that is for Windows is expected. If not, the 2 to 3 dollars are real ones.
- The terms of Azure were read through a tool that shortens long pages. All the others we read in full where they speak of Microsoft's software.
- That a disk of 30 GB has room for the update is expected: Amazon builds its images that way.
- That `runas` gives the same rights as signing in at the screen is expected too, as in the other round.
- The files say "Datacenter" where the evaluation copy says "Standard". For W1 and W5 that makes no difference that we know of.
