# A test lab on your Proxmox server

One block of text, pasted into the shell of your Proxmox web page, builds three small virtual machines. Whoever has the key, an agent or you, then installs Provaset on the first one and scans the other two. You do not need to be a developer.

## What it builds

| Machine | System | Size | Networks |
| --- | --- | --- | --- |
| `provaset-lab` | Ubuntu 24.04. Provaset runs here | 4 cores, 3 GB memory (4 GB when the server has plenty), 60 GB disk | Yours, with an address from your router, and the lab |
| `provaset-old-debian` | Debian 12 from February 2024, with known flaws, and it stays like that | 1 core, 768 MB, 10 GB | Only the lab, 10.77.0.11 |
| `provaset-rocky` | Rocky Linux 9 | 1 core, 1.5 GB, 15 GB | Only the lab, 10.77.0.12 |

The disks are thin: together they take about 5 GB at first, and more only when they fill up. Each machine gives a part of its memory back when the server is short of it.

## Why this is safe for the server and your network

- **It asks first.** It shows what it will build, and then the exact lines for the network. Only `yes` goes on. With `--dry-run` it only shows.
- **Your machines and settings stay as they are.** It adds machines with free numbers from 7701, and one bridge with a free name, from `vmbr77`, in a file of its own. When your server does not read that directory yet, one line is added to `/etc/network/interfaces`, and it shows that line before. No address and no route of the server changes. When somebody left network changes in the web page without applying them, it stops. The new bridge is not in the list under **System**, **Network**, because Proxmox does not show bridges from other files there. You see it under **Hardware** of the three machines.
- **The vulnerable machines cannot reach your network or the internet.** Their bridge has no network card, and the server itself has no address in it. Only `provaset-lab` is in both networks, and it passes nothing on.
- **Storage.** It takes no storage that would get fuller than 80 percent with a lab whose disks are all full, and it says which storage of your server is above 90 percent. That is checked while it builds. Later your other machines can still fill the same storage, so look at it now and then.
- **Memory.** At least 4 GB stay available for your other machines, or a machine is not started. While it builds, one machine runs at a time. Later they start one after the other. When the memory of the server runs out all the same, Linux ends the machines of the lab first and not one of yours. A machine that you start in the web page has lost this mark, and `bash /root/provaset-lab/create-lab.sh` sets it again.
- **The downloads** come from Ubuntu, Debian and Rocky Linux, and each one is compared with a checksum that stands in the script.
- **Login only with one key.** The account is `lab`, and it has no password. The agent gets no login to Proxmox.
- The machines do not start with the server and get less processor time than yours when it is busy. Their disks are not in the backups. A backup job for all machines keeps only a small file with their settings.

**What the key opens.** Whoever has it is administrator of the three machines. `provaset-lab` stands in your network like a computer that somebody plugged in, so that person reaches every device there, also the login pages of Proxmox and of your router, and can read the logins that are stored in Provaset. The key belongs on the Windows machine and nowhere else. Do you use the firewall of Proxmox already? The card of `provaset-lab` has it when the card of the Windows machine has it, and rules for this machine can keep it away from the rest of your network. Do not switch the firewall on only for this: it then works for the whole server.

## Build it

**First make the block,** on a Linux computer with this project (`git clone https://github.com/Truvis/AIP-Provaset.git provaset && cd provaset`). Did somebody send you one? Then begin with the list below.

```sh
ssh-keygen -t ed25519 -f ~/.ssh/provaset_lab
scripts/proxmox/make-paste.sh --key-file ~/.ssh/provaset_lab.pub > block.txt
```

The key is the login to the three machines. The block holds its public half and both scripts as comments that the server unpacks, checksums that notice a damaged paste, and the call. Do not commit it. Two options:

- `--like NUMBER` names a virtual machine of the server: `provaset-lab` gets its first card in the same network. Take one that your own computer reaches. Without it the server shows its machines and asks.
- `--address 192.0.2.50/24 --gateway 192.0.2.1`, with a free address, when no router gives out addresses in that network.

**Then build:**

1. Open the web page of Proxmox. Click your **server** on the left, not a machine, then **Shell**.
2. Copy the whole block and paste it there (right click, or Ctrl+Shift+V). The last line then says `The whole text has arrived. Now press Enter once.` Do that. When you see a line with `STOPPED` above it, that is only a part of the text.
3. Read what it shows and type `yes`. It asks twice.
4. Leave the page open. It loads 1.6 GB and starts each machine once.

When something interrupts it, type `bash /root/provaset-lab/create-lab.sh` and it goes on with what is missing. A machine that is finished is never built again.

A lab that is there already has to be removed before, for example for another key.

## What to send back

Did you make the block yourself? Then keep these lines: you need the address and the fingerprints to log in. Otherwise send back only the lines between the two dashed lines at the end: the address of `provaset-lab`, three fingerprints of host keys, the numbers and networks of the machines, and the fingerprint of the key that can log in. Nothing in them is secret. Mark them with the mouse, then right click and **Copy**. Do not press Ctrl+C there: in this window it stops the program that runs.

`bash /root/provaset-lab/create-lab.sh` shows them again later. When everything is there it builds nothing, and it asks before it starts a machine that you have stopped.

## How the agent works then

The agent is whoever has the key. When you work alone, that is you, and your computer stands in the place of the Windows machine.

From the Windows machine to `provaset-lab`, and through it to the targets. The agent first writes this into `.ssh\config` of its account there, with the address that you sent:

```
Host provaset-lab
    HostName ADDRESS
Host provaset-old-debian
    HostName 10.77.0.11
    ProxyJump provaset-lab
Host provaset-rocky
    HostName 10.77.0.12
    ProxyJump provaset-lab
Host provaset-*
    User lab
    IdentityFile ~/.ssh/provaset_lab
    IdentitiesOnly yes
```

`ssh provaset-lab` shows a fingerprint the first time. It has to be the one that you sent. Then Provaset is installed as in `docs/VM_TESTING.md`, section 2, and `scripts/prepare-target.sh` prepares the targets. `scripts/check-machine.sh` finds 3 GB of memory a little small for the build, so the machine has 4 GB of swap space on its disk.

The console is started for the lab and for nothing else, from the directory of the project:

```
scripts/start-console.sh --networks "10.77.0.0/24"
```

Without this option it suggests your own network, because that is the one with the way out, and it would refuse the two targets. Your network is added only when you ask for it. Does the text that you sent back name another network than `10.77.0.0/24`? Then that one belongs in this line, and its addresses in the file above.

Each machine has a snapshot `fresh` from the end of its first start. You can go back to it in the web page under **Snapshots**.

To try an update on a target, it needs the internet for a moment. On `provaset-lab`: `sudo lab-internet on`, and afterwards `sudo lab-internet off`. Your own network stays closed for the targets, and after a restart it is off.

## See the results in the browser

Sign in to the Windows machine with the same account that the agent uses, because the key and the file `.ssh\config` belong to it. Open a command prompt, type this and leave the window open:

```
ssh -N -L 8443:127.0.0.1:8443 provaset-lab
```

Then open <https://localhost:8443> in the browser of the same machine. The console is not reachable from your network. The browser warns about the certificate, and the first page asks for a **setup token**. The agent gives you both the token and the fingerprint of the certificate to compare. Or read them yourself in a second window: `ssh provaset-lab`, then `cd provaset && scripts/start-console.sh`. `docs/CONSOLE_GUIDE.md`, sections 1 and 2, explains the rest.

## Take the access away, or remove everything

| What you want | What to do |
| --- | --- |
| A pause | Shut down `provaset-lab` in the web page. Without it nobody reaches the targets either |
| No login any more | On the Windows machine: `ssh provaset-lab "rm ~/.ssh/authorized_keys; sudo reboot"`, then delete `provaset_lab` and `provaset_lab.pub` in `.ssh`. Deleting only the files is enough when nobody has a copy of them. The snapshot `fresh` still knows the key: going back to it lets the key in again |
| The key may have been copied | Shut down `provaset-lab` at once. Then remove everything and build it again with a new key, and change the logins that Provaset had stored. A block with a new key alone changes nothing: the machines and their snapshots keep the old one, and the script stops and says so |
| Remove everything | In the shell of the server: `bash /root/provaset-lab/remove-lab.sh` |

`remove-lab.sh` shows what it will remove and asks. It takes only machines that have the tag `provaset-lab`, one of the three names, and the description that the first script wrote. It also removes the bridge, unless another machine uses it, and the directory `/root/provaset-lab`. When Proxmox has locked a machine, for example during a backup, it says what to do.

## With a machine that you already have

Provaset can also go onto an existing Ubuntu 24.04 or Debian 12 with 2 cores, 4 GB memory and 40 GB disk. Then nothing changes on the Proxmox server. Log in to that machine. It needs an SSH server and `sudo`, and this line installs the first one: `sudo apt install -y openssh-server`. When a Debian says that `sudo` was not found, type `su -` and then `apt install -y sudo openssh-server`, and stay in that window. Then paste this, with the public key that you were sent:

```sh
KEY='ssh-ed25519 AAAA...'
sudo adduser --disabled-password --gecos 'Provaset lab' lab
sudo install -d -m 700 -o lab -g lab /home/lab/.ssh
echo "$KEY" | sudo install -m 600 -o lab -g lab /dev/stdin /home/lab/.ssh/authorized_keys
echo 'lab ALL=(ALL) NOPASSWD:ALL' | sudo install -m 440 /dev/stdin /etc/sudoers.d/provaset-lab
hostname -I; ssh-keygen -l -f /etc/ssh/ssh_host_ed25519_key.pub
```

Send back the last two lines. `sudo` without a password means that the key can do everything on this machine, so take one that has nothing else on it. A machine that is only scanned needs much less: `scripts/prepare-target.sh`. To take the access away: `sudo userdel --remove lab && sudo rm /etc/sudoers.d/provaset-lab`.

## What was tried, and what was not

Nobody who worked on this has a Proxmox server. This was tried in December 2026:

- `scripts/tests/test_proxmox.py` runs the scripts against stand-ins that refuse every option and value that the manual pages of Proxmox VE 8.3 do not allow. It covers the refusals, a stop in the middle, another person who takes a number at the same time, a damaged paste, and the removal.
- An earlier version of the scripts with the real programs of Proxmox VE 8.3.4 in a container, with the real three systems: the bridge, the disks, the first settings, the snapshots, the way on after a stop, and the removal.
- The first and the second start of all three systems in an emulator, one by one. Ubuntu and the old Debian with the scripts as they are here, Rocky Linux with the version before. Each machine told its address and keys, and the key could log in. The old Debian still had its old SSH server and no updates by itself. After the key was taken out, nobody could log in to it any more.
- The paste, through the real terminal page and terminal program of Proxmox VE 8 in a browser, into the bash of Debian 12. The part of the server in between was a stand-in.
- `lab-internet` with three separate networks: closed, open for the internet only, closed again.

Not tried: a server with real processors for virtual machines, all three machines running together, LVM-thin and ZFS storage, VLANs, a cluster, a running Proxmox VE 9, the way from Windows through `provaset-lab` to the targets, and a server whose memory really runs out.
