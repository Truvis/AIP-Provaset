# The web console: a guide

The console shows in the browser which of your Linux machines have known flaws, which of them matter first, and what ends them. It logs in to the machines over SSH with a key, reads packages and settings, and changes nothing.

This guide is for the person who installs and uses it. You copy commands into a terminal. You do not need to be a developer. The commands start in the project directory. Every script explains itself with `--help`.

- [1. Install](#1-install)
- [2. The first sign-in](#2-the-first-sign-in)
- [3. One-time codes](#3-one-time-codes)
- [4. The first machine](#4-the-first-machine)
- [5. What a finding means](#5-what-a-finding-means)
- [6. Many machines at once](#6-many-machines-at-once)
- [7. Schedules, reports, mail](#7-schedules-reports-mail)
- [8. Users and roles](#8-users-and-roles)
- [9. Every day, every month](#9-every-day-every-month)
- [10. Backup and restore](#10-backup-and-restore)
- [11. Update](#11-update)
- [12. When you are locked out](#12-when-you-are-locked-out)
- [13. A new master key](#13-a-new-master-key)
- [14. Other computers, your own certificate, a proxy](#14-other-computers-your-own-certificate-a-proxy)
- [15. The configuration file](#15-the-configuration-file)
- [16. When something goes wrong](#16-when-something-goes-wrong)
- [17. What is not there yet](#17-what-is-not-there-yet)

## 1. Install

You need a machine with Ubuntu 24.04 or Debian 12, 2 processors, 4 GB of memory and 25 GB of disk. `docs/VM_TESTING.md` sections 1 and 2 go from an empty virtual machine to this point:

```sh
scripts/install.sh
```

Then start the console:

```sh
scripts/start-console.sh
```

The script asks **which networks the console may scan** and suggests the one that the machine is in. The console never connects to an address outside of them. Name only networks that are yours. You can change the list later: `scripts/start-console.sh --networks "192.168.1.0/24 10.0.0.5"`.

It then shows four things. Leave them on the screen.

1. **Where the master key is.** Copy that file to a safe place, for example into your password manager: `cat ~/provaset-data/console/master.key`. It opens the SSH keys that the console stores. No backup contains it, and nobody can make it again.
2. **How to open the console.** Only the machine itself reaches it. From your own computer you go through SSH. Type the printed line on your computer and leave the window open:

   ```sh
   ssh -L 8443:127.0.0.1:8443 YOUR-NAME@ADDRESS
   ```

   Then open <https://localhost:8443>.
3. **The fingerprint of the certificate.** The browser warns, because the console made its certificate itself. Open the details of the certificate in the browser and compare the SHA-256 fingerprint with the one on the screen. Only when both are the same, go on.
4. **The setup token** for the first sign-in.

After a restart of the machine the console starts by itself. `scripts/stop-console.sh` stops it, `scripts/start-console.sh` starts it again and shows how to open it.

## 2. The first sign-in

The first page asks for the setup token. Type it and choose a user name and a password of at least 12 characters. You are now the first administrator. Reports call you "Administrator" until you change that under **Settings, Users**, your name, **Name in reports**. The token has no use any more.

When you closed the terminal too early, `scripts/start-console.sh` shows the token again, as long as there is no user.

## 3. One-time codes

Switch them on before you store the first SSH key: click your name, then **Account**, then **One-time code**. Scan the picture with an app on your phone that makes codes of six digits. Write down the ten recovery codes and keep them away from the phone.

To require codes from everybody who may change something, set `require_totp: true` in the configuration file (section 15).

## 4. The first machine

One SSH key for all machines is enough to begin with. The console makes it with the first machine, keeps the private half encrypted and never shows it. Later ones are made under **Settings, SSH keys**.

**Machines, Add a machine.** Five steps, and you can stop after each one. The machine waits in the list.

1. The address of the machine and a name.
2. The key.
3. **Two commands to copy.** Type them on the machine that is to be scanned. They make the account `provaset`, which has no password and may not use sudo, and let the key in.
4. **The host key.** The console shows the fingerprint that the machine answered with. Print it on the machine itself and compare: `for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -l -f "$f"; done`. This makes sure that nobody stands in between. The console does not log in before you have approved it.
5. **Try it once.** The page says what could be read and what could not, and what that costs. Then start the first scan.

**Nothing to try it on?** `scripts/start-test-targets.sh ssh-vuln` starts a small machine with an old SSH server, which only this machine reaches. Allow its network with `scripts/start-console.sh --networks "YOUR-NETWORK 172.30.77.0/24"`. Add a machine with the address `172.30.77.11`. In the place of step 3 copy the public key from Settings, SSH keys, and type here `scripts/start-test-targets.sh --console-key "ssh-ed25519 AAAA..."`. The script prints the fingerprints for step 4.

## 5. What a finding means

| Word | Meaning | What to do |
| --- | --- | --- |
| **Exposed** | The version has the flaw, and nothing on the machine stands in the way | Update, the first ones first |
| **Exposed by version** | The version is on a public list of versions with this flaw. Nobody looked at settings | Update with the next round |
| **Affected, exposure unknown** | Something that decides it could not be read | Treat it as exposed. The page says what was missing |
| **Affected, not exposed** | The version has the flaw, and a setting keeps it out of reach | Update when you can |
| **Version unknown** | Nobody knows whether this version has the flaw. The page says why: no data for the system, a package that somebody else built or that is from another release, two sources that disagree, or an update that is installed while the old program still runs | Treat it as open. For an old program: restart it |
| **Potential** | A web server says that it has an old version, or a library lies on the disk and nobody knows whether a program uses it. That may be wrong | Look at the machine |

Begin on the page **Fixes**: it lists updates, and one update often ends many findings. Findings that are known to be exploited come first. After you have updated a machine, press **Check again**.

A finding is closed only when a scan has seen that the flaw is gone. A machine that is off or refuses the login keeps its findings, and the page **Access** names it. When you live with a risk, use **Accept risk** and write down why. It comes back by itself when the time is over.

**Programs that nobody packaged.** This needs version data about programs, and `scripts/get-version-data.sh` below does not make it yet. With the data that it makes, no such program is looked for, and no page says so. With content that has it, a scan of a Linux machine also looks for 66 programs that people install by hand, among them Confluence, Jenkins, TeamCity, Tomcat, WordPress, Drupal and GitLab, and for 63 libraries inside of applications, among them Log4j, Struts, Spring and Next.js. It looks where programs run, in the usual directories and below the web server, and not on the whole disk. Such a finding names the directory. The console has no command for the update: use the way of the maker. For many of them only the flaws are known that somebody attacks. The page of the machine then says that the version data covers it only in part. A directory that the account may not enter counts there as well: `scripts/scan-ssh.sh` on the same machine names each one.

**"Unless this patch is in place."** Some makers repair a flaw without a new version number. Then the page names the patch and the place where you see it. When it is there, press **Accept risk or false alarm** on the page of the finding and write that down.

**"Gets no security fixes any more."** The release or the program has reached its end. The line names no flaw. New flaws stay open for good, so plan the replacement.

**An update that waits for a restart.** The package has the fix as soon as it is installed. The program has it when it was started again. Where Provaset sees that something runs since before its update, the overview, the list of machines (`Update: Waits for a restart`), the machine and the reports say so. It looks at the programs that a detection is about and at the kernel, and not at every program.

**Version data.** Without it the console knows only the few flaws that were studied one by one. This command adds public lists for Debian, Ubuntu, Red Hat Enterprise Linux and Alpine, with tens of thousands of flaws. It takes 5 to 30 minutes and about 700 MB:

```sh
scripts/get-version-data.sh
```

**This data is for tests.** A program made it, no person has approved it, and whether it may be used for more is not decided. Every page and report says so.

## 6. Many machines at once

**Machines, Import a list** takes a CSV file with the columns `name,address,port,user,credential,tags,owner`. Only `address` is needed. You see every line and its problems before anything is stored. Every machine needs the account and the key, too: **Settings, SSH keys**, your key, **Show the commands that put it on a machine**. They are the same for all machines. The host keys then wait under **Access, Host keys**. Paste what your machines print, and the console finds the pairs.

**Discovery** searches a network for machines. It is off until you name the networks: `scripts/start-console.sh --find-in "192.168.1.0/24"`.

- It pings each address, looks at a few ports of the devices that answer, one after the other with a second between, and reads what they say to everybody. It logs in nowhere and tries no password.
- **Is there a factory, a building control or a medical device on a network?** Then write that network into the configuration with the profile `lists-only`. Nothing of the console sends a packet there any more, also when somebody adds a machine in it. Some of these devices fail when somebody only knocks.
- Networks can have names and hours in which they may be searched. The comments in `console.yaml` show how.
- The console has to stand in the network to see all of it. In Docker it usually stands behind the network of Docker and misses devices that answer neither a ping nor a connection.

Give machines **tags**, for example `web` or `berlin`. Schedules and reports use them.

## 7. Schedules, reports, mail

**Scans, Schedules, Add.** Choose tags, days and time, and the latest time at which one more machine may be started. The page shows the next runs in your time.

**Reports, New report.** Nine types, from two pages for the management to a ZIP file with every list. A report keeps the numbers of the moment it was made. A report can be planned as well.

**Mail and webhooks.** The console sends nothing until you name the network of your mail server:

```sh
scripts/start-console.sh --mail-networks "192.168.1.25"
```

Then **Settings, Notifications, Add a mail server** (or a webhook), choose what it is told, and press **Send a test message**. The certificate of the server has to come from a public authority. One of your own company is refused, and there is no setting for it yet.

## 8. Users and roles

**Settings, Users, Add a user.** The console shows a one-time password that you hand over. It works for 48 hours.

| Role | May |
| --- | --- |
| Viewer | Read everything except the settings, and export |
| Operator | Also: add machines, scan, work on findings, accept risks, make reports |
| Reviewer | Also: judge detections. Only for people who write them |
| Admin | All that an operator may, and: users, SSH keys, tokens, changed host keys, the audit log |

Give everybody an account of their own. The audit log names who did what.

**API tokens** under Settings are for programs. `docs/openapi.yaml` describes the API.

## 9. Every day, every month

| When | What |
| --- | --- |
| Every day | Look at the overview: what is new, which machines could not be checked |
| Every night | `scripts/get-version-data.sh` and `scripts/backup-console.sh --keep 14`, see below |
| Every 14 days at the latest | `scripts/update-content.sh`. Signed content has an end date, and after it every page warns. `get-version-data.sh` does this as well |
| Every month | Update the machine itself and Provaset (section 11). Copy a backup to another computer. Try a restore now and then |

For the nights type `crontab -e` and add these two lines:

```
10 3 * * * $HOME/provaset/scripts/get-version-data.sh >/dev/null
20 2 * * * $HOME/provaset/scripts/backup-console.sh --keep 14 >/dev/null
```

They need an account that may use Docker without typing a password. When `sudo` asks for one, start the scripts by hand.

## 10. Backup and restore

```sh
scripts/backup-console.sh
```

The file is in `~/provaset-data/backups`. It has the machines, findings, users, reports, the encrypted SSH keys and the configuration. **The master key is not in it.** You need both for a restore, so keep both, and not in the same place. Treat the file like a password: it names your machines and their flaws. Copy it to another computer:

```sh
scp YOUR-NAME@ADDRESS:provaset-data/backups/FILE .
```

Bring it back:

```sh
scripts/restore-console.sh --list
scripts/restore-console.sh FILE
```

On a **new machine** run `scripts/install.sh` first, copy the backup and your copy of the master key to it, and name both: `scripts/restore-console.sh --master-key KEY-FILE FILE`.

What is there before the restore is moved to `~/provaset-data/before-restore-...` and not deleted. When the console from the backup does not start, the script puts everything back. After a restore start a scan: the console does not know what happened since the backup.

## 11. Update

Get the new version, then:

```sh
git pull
scripts/update-console.sh
```

Without git, unpack the new file over the project directory. The script builds the new program, makes a backup, starts it and waits until it works. When it does not, the old program comes back with the data of before, and the script says why. The console is away for less than a minute.

## 12. When you are locked out

**Password forgotten.** Another admin can make a new one under Settings, Users. When you are the only admin, type this on the machine with the console:

```sh
scripts/reset-admin.sh NAME
```

It prints a one-time password for 48 hours. When the phone is lost as well, add `--phone`. When you do not remember the name, type any: the script names the admins.

**The master key is lost.** Then nobody can open the stored SSH keys, and the console does not start. Look for your copy. Without one, move `~/provaset-data/console` away, start a new console and add the machines again.

## 13. A new master key

When somebody may have seen it, or somebody leaves who had a copy:

```sh
scripts/change-master-key.sh
```

Keep a copy of the new key. Older backups still need the old one, and the script says where it is.

## 14. Other computers, your own certificate, a proxy

**Other computers.** The way through SSH is the safest, because nobody else sees the console. To open the port for others on your network:

```sh
scripts/start-console.sh --open 192.168.1.20
```

The address is the one of this machine. Read the warning: the console holds the keys to your machines, and **a firewall such as ufw does not block a port that Docker opens**. Never open it to the internet. Switch one-time codes on for everybody first. The certificate changes, so compare the fingerprint again. `--close` takes it back.

**Your own certificate.** Copy the certificate with its chain and its key to the machine:

```sh
cp console.crt console.key ~/provaset-data/console/tls/
chmod 600 ~/provaset-data/console/tls/console.key
```

Open the port as above. Then change these lines in the configuration file (section 15) and start the console again. `public_url` is exactly what people type into the browser.

```yaml
  public_url: https://console.example.com:8443
  aliases:
    - "localhost:8443"
  tls:
    cert_file: "/console/tls/console.crt"
    key_file: "/console/tls/console.key"
```

After you have renewed the certificate, start the console again: `scripts/stop-console.sh && scripts/start-console.sh`.

**Behind a reverse proxy on the same machine**, for example nginx, which then has the certificate. Do not use `--open`. This command prints the address from which the proxy reaches the console:

```sh
sudo docker network inspect -f '{{(index .IPAM.Config 0).Gateway}}' provaset-console_default
```

Put it into the configuration file:

```yaml
  public_url: https://console.example.com
  behind_proxy: true
  trusted_proxies:
    - "172.18.0.1"
```

And in nginx:

```
location / {
    proxy_pass http://127.0.0.1:8443;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    client_max_body_size 6m;
}
```

The address can change when Docker makes the network again. The console then refuses the proxy, and you print it once more.

**A proxy on the way to the internet.** Set `HTTPS_PROXY` before you start `install.sh`, `update-console.sh` or `get-version-data.sh`. When it inspects the traffic, name a file with its certificates in `PROVASET_BUILD_CA`. The console itself does not need the internet.

## 15. The configuration file

`~/provaset-data/console/console.yaml`. The networks, the port and the address have options of `scripts/start-console.sh`. For the rest change the file with an editor, for example `nano ~/provaset-data/console/console.yaml`. Every setting has an explanation there. Then:

```sh
scripts/stop-console.sh && scripts/start-console.sh
```

The script checks the file first. When something is wrong it names the line, and nothing is lost. Do not change the paths and `listen: 0.0.0.0:8443`: they are the ones inside of the container. Who reaches the port is decided outside, with `--open`.

## 16. When something goes wrong

| What you see | What to do |
| --- | --- |
| `Port 8443 is in use on this machine` | Another program has it. `scripts/start-console.sh --port 9443`, and use the new number in the SSH line and in the browser |
| `is not the master key of this database` | The file `master.key` is not the one the data was encrypted with. Put your copy back. Do not make a new one |
| `can be read or changed by others` | `chmod 600 ~/provaset-data/console/master.key` |
| `The disk of the console is full` | Reading goes on, nothing new is stored, no finding is lost. Delete old backups and reports, or `sudo docker builder prune`. The console goes on by itself |
| The browser cannot open the page | Is the window with the `ssh -L` line still open? Does `scripts/start-console.sh` say that the console runs? |
| The browser shows another fingerprint | Stop. After `--open`, `--close` or a year the console has a new certificate: compare with the one that `scripts/start-console.sh` shows |
| `Login failed` at a machine | The page of the machine says what to look at. Mostly the two commands of step 3 were not typed there, or the SSH server limits who may log in |
| The host key of a machine changed | When you installed the machine again, an admin approves the new key. When nobody did, find out who answers there |
| No finding at all | Look at the machine: was it scanned, and does the console have data for its system? Without version data it knows a few flaws only |
| Content is old | `scripts/update-content.sh`, then **Settings, Content, Get new content now** |

More: `sudo docker logs --tail 50 provaset-console`. For the developers, `scripts/collect-results.sh --note "what happened"` packs reports and messages into one file, without keys.

## 17. What is not there yet

- Windows, VMware and network devices. The scanner can read them from the command line (`docs/WINDOWS_TESTING.md`, `docs/DEVICES.md`), and the console has no page for them yet. macOS is not read at all.
- An agent, SSH passwords and sudo on the machines. What the account may not read is reported as unknown.
- Sign-in with a company account (single sign-on), and connections to ticket systems. A link field, webhooks and the API are there.
- A second console that takes over when the first one fails, and scanners in other networks.
- Data of our own for Amazon Linux 2, Oracle Linux and Fedora. A scan reads what their own package manager knows about missing updates and says so. Flaws without an update are not in it. Other distributions, such as Photon or Arch, are read, and the scan says that it knows nothing about their versions.
- Version data that a person has approved, and detections that a person has reviewed. Every page says so.
- Machines that are reached over IPv6 only, and names that stand only in `/etc/hosts` of the machine with the console. Use the address.
- Anything that repairs a machine. Provaset only reads.
