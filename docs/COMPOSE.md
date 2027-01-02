# Provaset from compose.yaml

For Docker Compose, Dockhand, Portainer, Dockge and Komodo. `compose.yaml` and a few variables are all that is needed: no script, no file of the machine, no shell. The README has both files and the first steps. This page has the rest.

1. [What runs](#1-what-runs)
2. [The variables, and who wins](#2-the-variables-and-who-wins)
3. [Version data](#3-version-data)
4. [Updates and versions](#4-updates-and-versions)
5. [The master key](#5-the-master-key)
6. [Backup and restore](#6-backup-and-restore)
7. [A reverse proxy before it](#7-a-reverse-proxy-before-it)
8. [The programs](#8-the-programs)
9. [When something does not work](#9-when-something-does-not-work)
10. [From the scripts to compose.yaml](#10-from-the-scripts-to-composeyaml)

## 1. What runs

| Container | What it does | What it has |
| --- | --- | --- |
| `console` | The web pages and every scan | The open port, the way to your machines, the master key |
| `fetch` | Reads the public lists of flaws, at the first start and then once a day | The way to the internet. No key |
| `sign` | Makes the key that signs content on this machine, and signs the checks of this version and the version data | That key. No network |
| `backup` | Makes a backup every day, and one before a new version touches the data | The data and the backups. No network, no master key |

All four run as user 65532, without rights, on a read-only file system. Nothing of the machine is mounted, and nobody gets the socket of Docker. The first two images are the scanner and its helper, [built by GitHub](RUNBOOK.md#11-the-images) for x86-64.

| Volume | Holds | Who can write | Who can read |
| --- | --- | --- | --- |
| `console` | Users, machines, findings, reports, the certificate | console, backup | the same |
| `master-key` | The key that opens the logins in the database | console | console |
| `published` | Signed content, and the public keys that count | sign, backup | all |
| `signing` | The key that signs on this machine | sign, backup | the same |
| `version-data` | The lists as they were downloaded, about 1.5 GB | fetch | fetch, sign |
| `backups` | Finished backups | backup | backup |

`backup` writes to three of them for a restore and for nothing else.

At the first start `sign` makes its key and signs the checks that are in the image. Then the console starts, makes its master key and shows the setup token in its log. That takes about a minute after the images are there. `fetch` goes on in the background: first the packages of Linux distributions, in 5 to 30 minutes, then programs, Windows and network devices, in one to two hours. Settings, Detection content says what is being fetched.

## 2. The variables, and who wins

`.env.example` explains each one. Two have to be filled in, and without them nothing starts:

- `PROVASET_NETWORKS`: the networks that may be scanned.
- `PROVASET_ADDRESS`: the address as you type it into the browser. The certificate is made for it, and a request for another name is refused. A second name can follow after a space.

**A variable and a page never set the same thing.** The console reads the variables at every start and keeps nothing of them, so a changed one counts after the next deploy, and one that you take out has its default again. Users, machines, logins, schedules, exceptions and everything else that you set in the pages is in the database, and no variable touches it. What has neither, such as how long a report is kept, has the value of `examples/console.yaml`. If you need another one, use the way with the scripts.

**Who reaches the port.** `PROVASET_LISTEN` is `0.0.0.0`, because whoever deploys in a browser has no other way to the console. Everybody in your network then reaches the page for the sign-in. Until somebody has used the setup token, whoever can read the log of the container can become the administrator. Use it at once, set up one-time codes (`PROVASET_REQUIRE_CODES=yes` asks everybody for them), and never open the port to the internet. Docker opens it past a firewall such as ufw.

## 3. Version data

It is fetched at the first start, then every day at `PROVASET_UPDATE_AT` in the time zone `TZ`. After a start the container goes on where it was cut off, and it catches up on a day that it missed. When nothing could be fetched it tries again after 10, 20 and 40 minutes and so on.

The line "Version data" under Settings, Detection content says how it stands:

| It says | That means |
| --- | --- |
| Being fetched | With what, and since when |
| A day and an hour | The last run was good |
| Not fetched, or Last and a day | It did not work, or a list could not be read. The reason stands there, and the older data stays in use |
| Waits for a yes | A list changed much more than usual. One that was damaged looks like this, and so does a day on which much really changed. The log of `fetch` has the numbers |
| Off | `PROVASET_VERSION_DATA` is `off`. Only the checks that were written one by one look for flaws |
| Not known | `sign` or `fetch` does not run |

In a terminal of the container `fetch`:

```sh
fetch-now    # read the lists now
accept       # take what was held back
```

The data is made by a program from public lists, and no person has approved it. Every report says so.

`PROVASET_VERSION_DATA=debian ubuntu` fetches these two alone. Most severities come from the list of Red Hat, so with Debian alone most flaws are "Not rated".

The container is "unhealthy" when nothing could be fetched for three days.

## 4. Updates and versions

**An update is: fetch the images again, and deploy.** Before the new console starts, `backup` makes a copy of the data as it was. When it cannot, for example because the disk is full, the deploy ends with a message and the new console does not start. The old one is gone by then, and the data is as it was. Look at the log of `backup`, repair it, and deploy again. `PROVASET_BACKUPS=0` goes on without a backup.

**Both images belong together.** They are `ghcr.io/truvis/provaset:TAG` and `ghcr.io/truvis/provaset:tools-TAG`, and the one variable `PROVASET_TAG` names both, so a deploy of the whole stack takes a pair. A program that updates single containers can take one alone for a while:

| | What happens |
| --- | --- |
| The helper is newer | Content that the console cannot read is refused, the one in use stays, and the page says that the console needs an update |
| The console is newer | It takes the older content. Checks of the new version are missing until the helper is updated |
| Both | The page shows a line "Helper" with its version as long as the two differ |

**To stay on a version,** set `PROVASET_TAG` to its number, for example `0.7.0`. A number is given once and never moves. `latest` is what was built last from `main`, and that can be newer than the last number.

**To go back,** set the older number, deploy, and bring back the backup `provaset-before-update-...`. An older console does not open the database of a newer one.

## 5. The master key

It opens the logins to your machines that the console stores. No backup has it, and nobody can make it again.

**The console makes one** at its first start, and its log says so once. Take a copy for your password manager. It is the file `master.key` in the volume that ends in `master-key`:

- Dockhand: Volumes, the volume, Browse files.
- With a shell: `docker compose cp console:/key/master.key .`, and delete the file when it is in your password manager.

**Or bring your own,** when your program cannot show what is in a volume. `openssl rand -base64 32` makes one, and so does `new-master-key` in a terminal of `sign`, `fetch` or `backup`. Put it into `PROVASET_MASTER_KEY` before the first deploy, as a secret where the program has such a thing. After the first start take it out again and deploy: the key is in its volume then. A variable can be read by everybody who may use Docker on the machine (`docker inspect`), and programs keep variables in a file. That is why a file is better where you can have one.

**As a file or a secret of Docker:** this goes beside `compose.yaml` as `compose.override.yaml`, or into it. Nothing is copied into the volume then, and the file has to stay. User 65532 has to be able to read it.

```yaml
services:
  console:
    environment:
      PROVASET_MASTER_KEY_FILE: /run/secrets/provaset_master_key
    secrets: [provaset_master_key]
secrets:
  provaset_master_key:
    file: /srv/secrets/provaset-master.key
```

A key in the variable that is not the one of this console stops it with a message, and the one in the volume stays. The one exception is a restore: see below.

## 6. Backup and restore

**Every day** at `PROVASET_UPDATE_AT` a backup goes into the volume `backups`. The newest 7 stay (`PROVASET_BACKUPS`), and the last two from before an update. One that you have made yourself stays until you delete it. Each has the database, the certificate, the signed content and the key that signs it, and not the master key.

**Take them away from this machine.** In Dockhand: Containers, `backup`, Browse files, `/backups`. Or give the volume to its own backups: this volume alone is enough, because a copy of a running database can be damaged. With a shell: `docker compose cp backup:/backups ./provaset-backups`. Whoever has a backup has the names and the gaps of your machines. Keep it like a key.

**By hand,** in a terminal of the container `backup`:

```sh
backup             # makes one now
restore            # shows them all
restore NAME       # brings one back
```

To bring one back:

1. Stop the container `console`, and nothing else.
2. In a terminal of `backup`: `restore NAME`, and `y`.
3. Start `console` again.

What was there before stays in the volume of the console until the next restore. What happened after the backup is not known to this console, so scan again.

**On a new machine:** deploy, and put the file into the volume `backups` (in Dockhand: Containers, `backup`, Browse files, `/backups`, or `docker compose cp FILE backup:/backups/`). Do the three steps above, with one more before the last: put your copy of the master key into `PROVASET_MASTER_KEY` and deploy. The key that you type wins then, because it opens the database. Take it out again afterwards.

**A forgotten password,** when there is no other administrator: `reset-password NAME` in a terminal of `backup`. It shows a password that works once, within 48 hours. `reset-password NAME --reset-one-time-codes` also switches the one-time codes off.

## 7. A reverse proxy before it

The proxy has the certificate that browsers see, and speaks plain HTTP to port 8443 of the console. Three variables:

```sh
PROVASET_ADDRESS=https://provaset.example.com
PROVASET_REVERSE_PROXY=docker
PROVASET_LISTEN=127.0.0.1
```

`docker` stands for the networks of Docker that the console is in. A proxy on the same machine comes through their gateway, and one in a container is in one of them. For a proxy on another machine write its address, and leave `PROVASET_LISTEN` on an address that it reaches. The last stretch is not encrypted then, so this is for a network that you trust. Nobody but the proxy gets an answer.

The console needs two headers from it, and all of these send them: `Host` as the browser sent it, and `X-Forwarded-For`. An upload can have 6 MB.

**On the same machine, not in a container.** Caddy:

```
provaset.example.com {
    reverse_proxy 127.0.0.1:8443
}
```

nginx:

```
location / {
    proxy_pass http://127.0.0.1:8443;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    client_max_body_size 6m;
}
```

**In a container.** The proxy and the console have to share a network. Add that of the proxy to `compose.yaml`, here with the name `proxy`:

```yaml
services:
  console:
    networks: [default, proxy]
networks:
  proxy:
    external: true
```

- **Traefik:** these lines under `labels` of `console`, with your own entry point and resolver:

  ```yaml
      traefik.enable: "true"
      traefik.docker.network: proxy
      traefik.http.routers.provaset.rule: Host(`provaset.example.com`)
      traefik.http.routers.provaset.entrypoints: websecure
      traefik.http.routers.provaset.tls.certresolver: letsencrypt
      traefik.http.services.provaset.loadbalancer.server.port: "8443"
  ```

- **Caddy:** `reverse_proxy provaset-console-1:8443`.
- **Nginx Proxy Manager:** a proxy host with the scheme `http`, the name `provaset-console-1` and the port `8443`. Under SSL ask for the certificate and switch on "Force SSL".

The name of the container begins with the name of the stack.

Do not put the console on the internet, with a proxy or without. It holds the keys to your machines.

## 8. The programs

`compose.yaml` takes only what all of them can do: one file, `${VARIABLE:-default}`, named volumes, `depends_on` with a condition, health checks. It has no `build`, no `env_file`, no `secrets`, no `profiles`, no relative path and no `container_name`.

| | Dockhand | Portainer | Dockge | Komodo |
| --- | --- | --- | --- | --- |
| Paste the file | Stacks, Create | Stacks, Add stack, Web editor | `+ Compose` | Stack, written in the page |
| Variables | The panel beside it. Secrets are kept encrypted | Below the editor, or a file with "Load variables from .env file" | The `.env` beside it | "Environment", written to a file |
| From Git | Repository and the path `compose.yaml`, which is its default | Repository, with the compose path `compose.yaml` | No. It works on files | `repo`, and `file_paths` with `compose.yaml` |
| What a change in Git does | On a schedule or by a webhook, when a file beside `compose.yaml` changed. That is the whole repository here, and a deploy that changes nothing leaves the containers alone | On a schedule or by a webhook | | By a webhook |
| Newer images | Redeploy with "Pull images". For a stack from Git the option "Re-pull images" | "Re-pull image" at the update of the stack | Update | `auto_pull` is on. `auto_update` looks for them |
| A terminal in `backup` or `fetch` | Shell. It opens one as root, and that works | Console, as root or any other user | Yes | Yes |
| What is in a volume | Volumes, Browse files. To put a backup in: Containers, `backup`, Browse files, `/backups` | Not everywhere | No | No |
| Read in its documentation | [Stacks, Git, labels, volumes](https://dockhand.pro/manual/) and the [README](https://github.com/Finsys/dockhand) | [Add a stack](https://docs.portainer.io/user/docker/stacks/add), [webhooks](https://docs.portainer.io/user/docker/stacks/webhooks), which only its Business Edition has for a stack that is not from Git | [README](https://github.com/louislam/dockge) | [Docker Compose](https://komo.do/docs/deploy/compose), [variables](https://komo.do/docs/configuration/variables) |

This was read on 2 January 2027. What was tried:

- **Docker Compose** with every step of a person: `lab/stack/run.sh`.
- **Dockhand 1.0.62** on 2 January 2027, mostly in a browser that a program drove. Both files pasted: its check finds no problem, and the stack starts. Another tag in the variables and "Save & redeploy": the backup is made and the new version runs. The volume shows the master key, the commands work in its shell, and the files of `backup` go out and in. From a Git repository with the path `compose.yaml`: the stack starts. Not tried: "Pull images", because these images were built for the test and published nowhere, its schedules, webhooks and own backups.
- **Portainer, Dockge and Komodo** were not tried.

A terminal of root can do nothing by itself in these containers, because root has no rights there. So the commands hand their work to the container, and show what it says.

The label `dockhand.url` on `console` gives Dockhand a link with the right address. The others ignore it.

Docker Swarm does not work: it knows no `depends_on` with a condition.

## 9. When something does not work

| You see | Do this |
| --- | --- |
| `required variable PROVASET_NETWORKS is missing a value` | Fill it in, and `PROVASET_ADDRESS` |
| `port is already allocated` | Another program has the port. Set `PROVASET_PORT`, and the same number in `PROVASET_ADDRESS` |
| `no matching manifest`, `exec format error` | The images are for x86-64 only |
| `dependency failed to start: container ...-backup-1 is unhealthy` | The backup from before the update could not be made, so the new console was not started. The log of `backup` says why. Then deploy again |
| The browser says "not set up for the name in the request" | `PROVASET_ADDRESS` is not what you have typed. Put the right one in and deploy |
| "This console answers its proxy only" | `PROVASET_REVERSE_PROXY` is set and you have not come through the proxy, or the proxy is not in a network of the console |
| The token does not stand in the log any more | Restart `console`. As long as there is no user it shows a new one at every start |
| "This console may not connect to ..." | The address is not in `PROVASET_NETWORKS` |
| The version data is not fetched | The log of `fetch`. It needs a way to the internet: see `PROVASET_HTTPS_PROXY` |
| `Type this in a terminal of the container ...` | The command belongs to another container of the stack |

**To take everything away:** remove the stack with its volumes, or `docker compose down --volumes`. This deletes the backups too.

## 10. From the scripts to compose.yaml

1. `scripts/backup-console.sh`, and copy the file and `~/provaset-data/console/master.key` to where you need them.
2. `scripts/stop-console.sh`, so that the port is free.
3. Deploy `compose.yaml` with your networks, and bring the backup back as on a new machine (section 6).

The other way round does not work: a backup of this stack has no configuration file, and `scripts/restore-console.sh` says so.
