# A test lab on your Proxmox server

One block of text, pasted into the shell of your Proxmox web page, builds three small virtual machines. An agent then installs Provaset on the first one, scans the other two, and the results are there to read. You do not need to be a developer.

## What it builds

| Machine | System | Size | Networks |
| --- | --- | --- | --- |
| `provaset-lab` | Ubuntu 24.04. Provaset runs here | 4 cores, 3 GB memory (4 GB when the server has plenty), 60 GB disk | Yours, with an address from your router, and the lab |
| `provaset-old-debian` | Debian 12 from February 2024, with known flaws, and it stays like that | 1 core, 768 MB, 10 GB | Only the lab, 10.77.0.11 |
| `provaset-rocky` | Rocky Linux 9 | 1 core, 1.5 GB, 15 GB | Only the lab, 10.77.0.12 |

The disks are thin: together they take about 5 GB at first, and more only when they fill up. Each machine gives a part of its memory back when the server is short of it.

## Why this is safe for the server and your network

- **It asks first.** It shows what it will build, and then the exact lines for the network. Only `yes` goes on. With `--dry-run` it only shows.
- **Your machines and settings stay as they are.** It adds machines with free numbers from 7701, and one bridge with a free name, from `vmbr77`, in a file of its own. When your server does not read that directory yet, one line is added to `/etc/network/interfaces`, and it shows that line before. No address and no route of the server changes. When somebody left network changes in the web page without applying them, it stops.
- **The vulnerable machines cannot reach your network or the internet.** Their bridge has no network card, and the server itself has no address in it. Only `provaset-lab` is in both networks, and it passes nothing on.
- **Storage.** It takes no storage that would get fuller than 80 percent with a lab whose disks are all full, and it says which storage of your server is above 90 percent.
- **Memory.** At least 4 GB stay available for your other machines, or a machine is not started. While it builds, one machine runs at a time. Later they start one after the other.
- **The downloads** come from Ubuntu, Debian and Rocky Linux, and each one is compared with a checksum that stands in the script.
- **Login only with one key.** The account is `lab`, it has no password, and it may administer these three machines and nothing else. The agent gets no access to Proxmox.
- The machines do not start with the server, get less processor time than yours when it is busy, and are not part of its backups.

## Build it

1. Open the web page of Proxmox. Click your **server** on the left, not a machine, then **Shell**.
2. Copy the whole block that you were sent, paste it there (right click, or Ctrl+Shift+V) and press Enter.
3. Read what it shows and type `yes`. It asks twice.
4. Leave the page open. It loads 1.6 GB and starts each machine once.

When something interrupts it, type `bash /root/provaset-lab/create-lab.sh` and it goes on with what is missing. A machine that is finished is never built again.

*For the person who sends the block:* `scripts/proxmox/make-paste.sh --key-file lab.pub --like NUMBER > block.txt` makes it. `NUMBER` is the virtual machine that the agent works from: `provaset-lab` gets its first card in the same network. The block holds both scripts, checksums that notice a damaged paste, and the call. Do not commit it.

## What to send back

Only the lines between the two dashed lines at the end: the address of `provaset-lab`, three fingerprints of host keys, and the numbers and networks of the machines. Nothing in them is secret. `bash /root/provaset-lab/create-lab.sh` shows them again later. When everything is there it builds nothing, and it asks before it starts a machine that you have stopped.

## How the agent works then

From the Windows machine to `provaset-lab`, and through it to the targets. In `.ssh\config` of the account there, with the address that you sent:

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

`ssh provaset-lab` shows a fingerprint the first time. It has to be the one that you sent. Then Provaset is installed as in `docs/VM_TESTING.md`, section 2, and `scripts/prepare-target.sh` prepares the targets. Each machine has a snapshot `fresh` from the end of its first start. You can go back to it in the web page under **Snapshots**.

To try an update on a target, it needs the internet for a moment. On `provaset-lab`: `sudo lab-internet on`, and afterwards `sudo lab-internet off`. Your own network stays closed for the targets, and after a restart it is off.

## See the results in the browser

On the Windows machine, open a command prompt, type this and leave the window open:

```
ssh -N -L 8443:127.0.0.1:8443 provaset-lab
```

Then open <https://localhost:8443> in the browser of the same machine. The console is not reachable from your network. `docs/CONSOLE_GUIDE.md`, sections 1 and 2, explains the warning about the certificate and the first sign-in.

## Take the access away, or remove everything

| What you want | What to do |
| --- | --- |
| A pause | Shut down `provaset-lab` in the web page. Without it nobody reaches the targets either |
| No login any more | Delete `provaset_lab` and `provaset_lab.pub` in `.ssh` on the Windows machine. There is no other key and no password |
| Remove everything | In the shell of the server: `bash /root/provaset-lab/remove-lab.sh` |

`remove-lab.sh` shows what it will remove and asks. It takes only machines that have the tag `provaset-lab`, one of the three names, and the description that the first script wrote. It also removes the bridge, unless another machine uses it, and the directory `/root/provaset-lab`.

## With a machine that you already have

Provaset can also go onto an existing Ubuntu 24.04 or Debian 12 with 2 cores, 4 GB memory and 40 GB disk. Then nothing changes on the Proxmox server. Log in to that machine and paste this, with the public key that you were sent:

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

- `scripts/tests/test_proxmox.py` runs the scripts against stand-ins that refuse every option and value that the manual pages of Proxmox VE 8.3 do not allow. It covers the refusals, a stop in the middle, and the removal.
- The same scripts with the real programs of Proxmox VE 8.3.4 in a container, with the real three systems: the bridge, the disks, the first settings, the first start of each machine, the snapshots, the way on after a stop, and the removal. The processors were emulated, because the container has none for virtual machines. Afterwards the disks of both targets were read: one account, one key, no password, and the old Debian still has its old SSH server and no updates by itself.
- `lab-internet` with three separate networks: closed, open for the internet only, closed again.
- The paste, into the bash of Debian 12, in both ways in which a terminal can paste.

Not tried: a server with real processors for virtual machines, the last step with all three machines running (only with stand-ins), LVM-thin and ZFS storage, VLANs, a cluster, Proxmox VE 9, and the paste in the web page itself.
