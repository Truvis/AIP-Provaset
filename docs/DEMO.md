# Demo

`make demo` runs the two loops of this project on one machine and checks every step. It needs Docker, the scanner image (`make docker`), git, openssl and a Python with the pipeline installed (`pip install -e "./pipeline[dev]"`). It takes about 50 seconds when the lab's fixture images are built.

```sh
make docker
make demo
```

`make demo DEMO_ARGS=--keep` leaves the containers, the network, the volume and the work directory in place for a look around, and ends with the exact commands that remove them. Use those. `lab/e2e.py --purge` removes the containers of every lab run on the machine, also those of somebody else, and leaves the volume and the work directory.

The text blocks below are the real output of a run on 25 December 2026, in order. It was made with the seven samples. With the first batch the same steps count 19 detections. They were shortened where a line says `...`. The script itself shortens long output and says how many lines it left out. In the output, `provaset` is `bin/provaset`, `provaforge` is the command line of `pipeline/`, `$WORK` is a temporary directory and `<lab>` is the prefix of the containers that belong to the run. A line that starts with `#` explains the next command, and `[ok]` marks a check that passed. The script stops with exit code 1 at the first result that is not the expected one.

The run was recorded with engine 0.1.0. A run with 0.2.0 passes the same 29 checks and differs in three things: every scan also warns `there is no version data for debian 12: only single detections were checked`, because the content of the demo has no version rows, the summary of a release has a line `"bundles": 0`, and the first command of part 3 has `--network none`.

What the demo does not show: nothing here ran on GitHub, no live model was called, and no person reviewed anything. The reviewer in part 6 is a string that the script writes into a scratch clone.

## 1. Sign the content

The release step refuses content that no person has reviewed. For the lab there is an override that needs a key id starting with `dev-`. The script makes two releases, so that part 4 has an older one to offer.

```
# A throwaway key. Its id starts with dev-, which is what the development override asks for.

$ provaforge keygen --out $WORK/keys --key-id dev-demo

$ provaforge keygen --out $WORK/other --key-id dev-other

# The review gate. No person has reviewed the samples, so they are not released.

$ provaforge release --content $WORK/content --key-file $WORK/keys/dev-demo.private.json --require-provaset
provaforge: error: release refused, nothing was written:
  CVE-2021-23017.json: provenance.reviewed_by is empty; a person has to review it and add their name
  CVE-2021-3156.json: provenance.reviewed_by is empty; a person has to review it and add their name
... (5 more lines)
exit code 2
  [ok] refused, no index was written

# The development override. It warns, and works with a dev- key only.

$ provaforge release --content $WORK/content --key-file $WORK/keys/dev-demo.private.json --require-provaset --allow-unreviewed
!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
provaforge: WARNING: release: --allow-unreviewed is set, the review gate is OFF. This run covers 7 detections that no person has reviewed: CVE-2021-23017, CVE-2021-3156, CVE-2022-41741, CVE-2023-4911, CVE-2024-47176, CVE-2024-6387, CVE-2025-26465. The index is signed with development key 'dev-demo'. Never serve it to a scanner outside your own lab.
!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
{
  "content_version": 1,
... (17 more lines)
  [ok] two releases, content versions: 1 2
```

## 2. Pull it from a directory and over HTTPS

The scanner does not accept plain http, so the script serves the content over TLS on 127.0.0.1, with a certificate from a CA that it makes for the run. `SSL_CERT_FILE` tells the scanner to trust that CA.

```
$ provaset content pull --source $WORK/www/content --trust $WORK/trust --state $WORK/state-dir
content version 2 is active
  source      $WORK/www/content
  signed by   dev-demo
  generated   2026-12-25T01:38:14Z
  expires     2027-01-08T01:38:14Z
  detections  7 loaded, 0 skipped

# Plain http is refused by design, and so is a certificate from an unknown CA.

$ provaset content pull --source http://127.0.0.1:46479/content --trust $WORK/trust --state $WORK/state
provaset content: content source: plain http is not accepted, use an https URL, a file URL or a directory
exit code 2

$ provaset content pull --source https://127.0.0.1:46479/content --trust $WORK/trust --state $WORK/state
provaset content: content pull from https://127.0.0.1:46479/content: cannot fetch index.json: index.json: Get "https://127.0.0.1:46479/content/index.json": tls: failed to verify certificate: x509: certificate signed by unknown authority: the source is not answering
exit code 2

# With the CA of this run it works.

$ SSL_CERT_FILE=$WORK/ca/ca.pem provaset content pull --source https://127.0.0.1:46479/content --trust $WORK/trust --state $WORK/state
content version 2 is active
  source      https://127.0.0.1:46479/content
  signed by   dev-demo
  generated   2026-12-25T01:38:14Z
  expires     2027-01-08T01:38:14Z
  detections  7 loaded, 0 skipped
```

## 3. Scan from the pulled state, in the container

The service runs with `examples/host-rootfs/provaset.yaml`. Only `content.source` is changed. It runs as uid 65532, with a read-only root file system and no capabilities, and keeps its state in a named volume. The target is the unpacked file system of the `ssh-vuln` fixture.

```
  [ok] 13 lab fixtures are running and in the state they claim

# examples/host-rootfs/provaset.yaml with another content source. Nothing else is changed.

# Before the first pull there is no content, and the health check says so.

$ docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges:true --tmpfs /tmp -v demo-data:/data provaset:dev content status --state /data/state
provaset content: no active content set in /data/state
exit code 2

# The service: pull over HTTPS, scan the mounted file system, write a report.

$ docker run -d --name demo-service --network host --read-only --cap-drop ALL --security-opt no-new-privileges:true --tmpfs /tmp --health-interval 1s -e SSL_CERT_FILE=/ca/ca.pem -v $WORK/ca:/ca:ro -v $WORK/provaset.yaml:/config/provaset.yaml:ro -v $WORK/trust:/trust:ro -v $WORK/rootfs:/host:ro -v demo-data:/data provaset:dev
  [ok] health of the container: healthy
  [ok] exit code after docker stop: 0

$ docker logs demo-service
2026-12-25T01:38:18Z provaset 0.1.0 started: 1 target(s), content from https://127.0.0.1:46479/content
2026-12-25T01:38:18Z content version 2 is active, signed by dev-demo, expires 2027-01-08T01:38:14Z: 7 detection(s) loaded, 0 skipped
2026-12-25T01:38:18Z scan round finished: 1 target(s), 0 not scanned, 1 exposed, 0 potential, 1 exposure unknown, 0 version unknown. Report /data/reports/report-20261225T013818Z.json
2026-12-25T01:38:23Z stopped

$ python3 lab/demo_tools.py verdicts $WORK/reports/report-20261225T013818Z.json
rootfs:/host CVE-2024-6387 exposed high
rootfs:/host CVE-2025-26465 affected_exposure_unknown medium
  [ok] report: verified, stale, content version: true false 2

# The same state in a one-shot scan of an offline and a remote target. The state is mounted read-only.

$ docker run --rm --network <lab> --read-only --cap-drop ALL --security-opt no-new-privileges:true --tmpfs /tmp -v demo-data:/data:ro -v $WORK/rootfs:/host:ro provaset:dev scan --target rootfs:/host http://nginx-vuln-on --state /data/state --format table
provaset scan report
  scanner    0.1.0
  generated  2026-12-25T01:38:24Z
  mode       normal
  content    version 2, age 10s, generated 2026-12-25T01:38:14Z, expires 2027-01-08T01:38:14Z
  trust      signature verified, key dev-demo
  source     https://127.0.0.1:46479/content
  loaded     7 detections, 0 skipped
...
WARNING: 3 of 3 findings come from detections that no person has reviewed. They say NO in the REVIEWED column.

target rootfs:/host (rootfs, id /host)
...
  PRIORITY  ID              VERDICT                    BASIS             PACKAGE         INSTALLED          FIXED              TIER  KEV  REVIEWED
  high      CVE-2024-6387   exposed                    condition_met     openssh-client  1:9.2p1-2+deb12u2  1:9.2p1-2+deb12u3  T1    no   NO
      title: OpenSSH sshd signal handler race condition may allow remote code execution as root
...
  medium    CVE-2025-26465  affected_exposure_unknown  exposure_unknown  openssh-client  1:9.2p1-2+deb12u2  1:9.2p1-2+deb12u5  T3    no   NO
      title: OpenSSH client accepts a forged host key when VerifyHostKeyDNS is enabled
      missing facts: kv./etc/ssh/ssh_config
      note: exposure could not be evaluated: no such key: verifyhostkeydns (reading kv./etc/ssh/ssh_config)
...
  counts: exposed 1, potential 0, affected_exposure_unknown 1, affected_not_exposed 0, version_unknown 0, not_affected 1, not_applicable 4

target http://nginx-vuln-on (http)
  detections: 1 evaluated, 0 failed, 6 not run because they carry no probe

  PRIORITY  ID              VERDICT                    BASIS             PACKAGE         INSTALLED          FIXED              TIER  KEV  REVIEWED
  high      CVE-2021-23017  potential                  remote_banner     -               1.20.0             1.20.1             T1    no   NO
      title: nginx resolver off-by-one write when handling a DNS response
      confidence: remote_banner
      note: Read from an unauthenticated response header. A distribution package can carry a backported fix under the same upstream version, and a banner can be changed or hidden. Confirm with a credentialed scan.
...
exit code 1
```

## 4. What the scanner refuses

Every refusal is followed by two checks: content version 2 is still the active set, and a scan from it gives the findings it gave before. Exit code 3 means that the content could not be trusted.

```
# The scan every refusal is followed by. It has to give the same findings each time.

$ provaset scan --target rootfs:$WORK/rootfs --state $WORK/state --output $WORK/before.json
exit code 1
rootfs:$WORK/rootfs CVE-2024-6387 exposed high
rootfs:$WORK/rootfs CVE-2025-26465 affected_exposure_unknown medium

# One byte of the index changed.

$ python3 lab/demo_tools.py flip $WORK/www/bad-index/index.json "content_version": 2 "content_version": 9
index.json, byte 50: "content_version": 2 became "content_version": 9

$ SSL_CERT_FILE=$WORK/ca/ca.pem provaset content pull --source https://127.0.0.1:46479/bad-index --trust $WORK/trust --state $WORK/state
provaset content: content pull from https://127.0.0.1:46479/bad-index: index signature does not verify: key id "dev-demo"
exit code 3
  [ok] version 2 is still active and gives the same findings

# Signed by a key the scanner does not trust. The index is valid otherwise.

$ SSL_CERT_FILE=$WORK/ca/ca.pem provaset content pull --source https://127.0.0.1:46479/other-key --trust $WORK/trust --state $WORK/state
provaset content: content pull from https://127.0.0.1:46479/other-key: index is signed with a key that is not trusted: key id "dev-other"
exit code 3
  [ok] version 2 is still active and gives the same findings

# The same, with the trusted key id written into the signature.

$ SSL_CERT_FILE=$WORK/ca/ca.pem provaset content pull --source https://127.0.0.1:46479/other-key --trust $WORK/trust --state $WORK/state
provaset content: content pull from https://127.0.0.1:46479/other-key: index signature does not verify: key id "dev-demo"
exit code 3
  [ok] version 2 is still active and gives the same findings

# No signature.

$ SSL_CERT_FILE=$WORK/ca/ca.pem provaset content pull --source https://127.0.0.1:46479/no-signature --trust $WORK/trust --state $WORK/state
provaset content: content pull from https://127.0.0.1:46479/no-signature: index signature is missing: index.json.sig was not found
exit code 3
  [ok] version 2 is still active and gives the same findings

# An older release, correctly signed.

$ SSL_CERT_FILE=$WORK/ca/ca.pem provaset content pull --source https://127.0.0.1:46479/older --trust $WORK/trust --state $WORK/state
provaset content: content pull from https://127.0.0.1:46479/older: content version is lower than the last accepted version: offered 1, last accepted 2
exit code 3
  [ok] version 2 is still active and gives the same findings

# One byte of a detection changed, so that the vulnerable openssh would pass as fixed. The index is intact. A new scanner skips that detection and says so.

$ python3 lab/demo_tools.py flip $WORK/www/bad-detection/detections/CVE-2024-6387.json "fixed": "1:9.2p1-2+deb12u3" "fixed": "1:9.2p1-2+deb12u2" --after "id": "debian-12"
CVE-2024-6387.json, byte 3245: "fixed": "1:9.2p1-2+deb12u3" became "fixed": "1:9.2p1-2+deb12u2"

$ SSL_CERT_FILE=$WORK/ca/ca.pem provaset content pull --source https://127.0.0.1:46479/bad-detection --trust $WORK/trust --state $WORK/state-new
content version 2 is active
  source      https://127.0.0.1:46479/bad-detection
  signed by   dev-demo
  generated   2026-12-25T01:38:14Z
  expires     2027-01-08T01:38:14Z
  detections  6 loaded, 1 skipped
    skipped CVE-2024-6387: sha256 mismatch: the file does not match the digest in the index

$ provaset scan --target rootfs:$WORK/rootfs --state $WORK/state-new --output $WORK/skipped.json
warning: 1 detection(s) were skipped when the content was loaded. The report says which and why.
  [ok] the report names the skipped detection: CVE-2024-6387

# A scanner that already holds that detection does not need the damaged copy.

$ SSL_CERT_FILE=$WORK/ca/ca.pem provaset content pull --source https://127.0.0.1:46479/bad-detection --trust $WORK/trust --state $WORK/state
content version 2 is active
  source      https://127.0.0.1:46479/bad-detection
  signed by   dev-demo
  generated   2026-12-25T01:38:14Z
  expires     2027-01-08T01:38:14Z
  detections  7 loaded, 0 skipped
  [ok] version 2 is still active and gives the same findings

# An expired index, with a maximum age. Correctly signed, newer version number.

$ python3 lab/demo_tools.py resign $WORK/www/expired $WORK/keys/dev-demo.private.json --age-days 30 --expired-days 16
content version 3, generated 2026-11-25T01:38:28Z, expired 2026-12-09T01:38:28Z, signed by dev-demo

$ SSL_CERT_FILE=$WORK/ca/ca.pem provaset content pull --source https://127.0.0.1:46479/expired --trust $WORK/trust --state $WORK/state --max-content-age 240h
provaset content: content pull from https://127.0.0.1:46479/expired: content is expired: content version 3 expired at 2026-12-09T01:38:28Z and was generated 720h0m0s ago, the limit is 240h0m0s
exit code 3
  [ok] version 2 is still active and gives the same findings

# The same index without a maximum age is used, and every report says that it is stale.

$ SSL_CERT_FILE=$WORK/ca/ca.pem provaset content pull --source https://127.0.0.1:46479/expired --trust $WORK/trust --state $WORK/state-stale
content version 3 is active
  source      https://127.0.0.1:46479/expired
  signed by   dev-demo
  generated   2026-11-25T01:38:28Z
  expires     2026-12-09T01:38:28Z
  detections  7 loaded, 0 skipped
warning: the content expired on 2026-12-09T01:38:28Z. Scans run in strict mode until newer content is pulled.

$ provaset scan --target rootfs:$WORK/rootfs --state $WORK/state-stale --output $WORK/stale.json
warning: the content is past its expiry. Strict mode was forced.
exit code 1
  [ok] report: stale, strict: true true

$ provaset scan --target rootfs:$WORK/rootfs --state $WORK/state-stale --max-content-age 240h
provaset scan: content is expired: content version 3 expired at 2026-12-09T01:38:28Z and was generated 720h0m1s ago, the limit is 240h0m0s
exit code 3
```

Two results here are not refusals, by design. A damaged detection is skipped and named, because one bad file must not cost a scanner all other detections. Expired content is used and marked, because old checks are better than none. `--max-content-age` turns the second into a refusal.

## 5. The pipeline drafts three detections

The evidence and the model outputs are recordings. The outputs were written for the tests and not recorded from the API, so this shows that the pipeline works and nothing about the quality of real drafts. A local bare repository stands in for GitHub, so there is a branch and no pull request.

```
# Recorded evidence and recorded model outputs. No network, no API key. The scanner lints and tests each result.

$ python3 pipeline/tests/fixtures/tools/seed_cache.py $WORK/work
32 captured responses written to $WORK/work/cache/http

$ provaforge run --work $WORK/work --offline --dry-run --scope pipeline/tests/fixtures/scope.yaml --backend replay --replay-dir pipeline/tests/fixtures/replay --require-provaset --source ids --id CVE-2024-6387 --id CVE-2024-47176 --id CVE-2021-23017
  [ok] CVE-2024-6387, result and scanner checks: assembled passed
  [ok] CVE-2024-47176, result and scanner checks: assembled passed
  [ok] CVE-2021-23017, result and scanner checks: assembled passed

# A bare repository stands in for GitHub. Its default branch holds no detection yet.

$ provaforge publish --work $WORK/work --repo $WORK/operator --id CVE-2021-23017 --no-pr

$ provaforge publish --work $WORK/work --repo $WORK/operator --id CVE-2024-47176 --no-pr

$ provaforge publish --work $WORK/work --repo $WORK/operator --id CVE-2024-6387 --no-pr

$ git -C $WORK/origin.git for-each-ref --format %(refname:short) refs/heads
main
proposals/CVE-2021-23017-20261225T013831Z
proposals/CVE-2024-47176-20261225T013831Z
proposals/CVE-2024-6387-20261225T013831Z
  [ok] three proposal branches
  [ok] the default branch is where it was: ed825210efece28f2809d347c7867d1d95004c50
  [ok] files the proposal changes: content/detections/CVE-2021-23017.json
  [ok] files the proposal changes: content/detections/CVE-2024-47176.json
  [ok] files the proposal changes: content/detections/CVE-2024-6387.json
```

## 6. The review gate, a simulated review, a release

```
# Merged without a review, on a scratch clone. The release step refuses.

$ provaforge release --content $WORK/reviewer/content --key-file $WORK/keys/dev-demo.private.json --require-provaset
provaforge: error: release refused, nothing was written:
  CVE-2021-23017.json: provenance.reviewed_by is empty; a person has to review it and add their name
  CVE-2024-47176.json: provenance.reviewed_by is empty; a person has to review it and add their name
  CVE-2024-6387.json: provenance.reviewed_by is empty; a person has to review it and add their name
exit code 2
  [ok] refused, no index was written

# The human step, simulated. The name goes into this scratch clone and nowhere else.

$ python3 lab/demo_tools.py review $WORK/reviewer/content/detections/CVE-2021-23017.json demo-reviewer

$ python3 lab/demo_tools.py review $WORK/reviewer/content/detections/CVE-2024-47176.json demo-reviewer

$ python3 lab/demo_tools.py review $WORK/reviewer/content/detections/CVE-2024-6387.json demo-reviewer

# Now the release works, without the development override.

$ provaforge release --content $WORK/reviewer/content --key-file $WORK/keys/dev-demo.private.json --require-provaset
{
  "content_version": 1,
  "generated_at": "2026-12-25T01:38:33Z",
  "expires_at": "2027-01-08T01:38:33Z",
  "entries": 3,
  "revoked": [],
  "unrevoked": [],
  "unreviewed": [],
... (3 more lines)

$ SSL_CERT_FILE=$WORK/ca/ca.pem provaset content pull --source https://127.0.0.1:46479/pipeline/content --trust $WORK/trust --state $WORK/state-pipeline
content version 1 is active
  source      https://127.0.0.1:46479/pipeline/content
  signed by   dev-demo
  generated   2026-12-25T01:38:33Z
  expires     2027-01-08T01:38:33Z
  detections  3 loaded, 0 skipped
```

## 7. The pipeline's detections against the samples

Both sets are pulled content, and both scan the same 13 running fixtures. The verdicts of the samples are also compared with `lab/expected.yaml`. The script knows the differences below and the reason for each. A new one, or one that disappears, fails the demo.

```
  [ok] exit code of the scan with the pipeline's detections: 1
  [ok] exit code of the scan with the samples: 1
  [ok] reviewed, sample and pipeline finding: false true

$ python3 lab/demo_tools.py compare --bin bin/provaset --samples $WORK/content --pipeline $WORK/www/pipeline/content --sample-report $WORK/samples.json --pipeline-report $WORK/pipeline.json --run-id 0138104696
CVE             FIXTURE           SAMPLE                      PIPELINE
CVE-2021-23017  nginx-vuln-on     exposed                     version_unknown             differs
CVE-2021-23017  nginx-vuln-off    affected_not_exposed        version_unknown             differs
CVE-2021-23017  nginx-fixed-on    not_affected                version_unknown             differs
CVE-2021-23017  nginx-backport    not_affected                version_unknown             differs
CVE-2021-23017  alpine            not_affected                version_unknown             differs
CVE-2024-47176  cups-vuln         exposed                     exposed
CVE-2024-47176  cups-fixed        not_affected                not_affected
CVE-2024-47176  cups-vuln-off     affected_not_exposed        affected_not_exposed
CVE-2024-6387   ssh-vuln          exposed                     exposed
CVE-2024-6387   ssh-fixed         not_affected                not_affected
CVE-2024-6387   ssh-vuln-lgt0     affected_not_exposed        affected_not_exposed
CVE-2024-6387   ssh-vuln-off      affected_not_exposed        affected_not_exposed
CVE-2024-6387   rpm               version_unknown             version_unknown
8 the same, 5 different, 26 pairs not shown because neither applies
  CVE-2021-23017 on nginx-vuln-on: The Debian feed was captured after Debian 10 and 11 left it, so the pipeline has no row for them. The CVE record names the product in free text, so the pipeline has no product row and nothing else can decide a build from nginx.org.
  CVE-2021-23017 on nginx-vuln-off: The Debian feed was captured after Debian 10 and 11 left it, so the pipeline has no row for them. The CVE record names the product in free text, so the pipeline has no product row and nothing else can decide a build from nginx.org.
  CVE-2021-23017 on nginx-fixed-on: The Debian feed was captured after Debian 10 and 11 left it, so the pipeline has no row for them. The CVE record names the product in free text, so the pipeline has no product row and nothing else can decide a build from nginx.org.
  CVE-2021-23017 on nginx-backport: The Debian feed was captured after Debian 10 and 11 left it, so the pipeline has no row for them.
  CVE-2021-23017 on alpine: The scope of the recorded run asks for Alpine 3.20 to 3.22 and the fixture is 3.19.

CVE-2021-23017, what the files say differently:
  tier: sample T1, pipeline T3
  cvss_v3: sample 7.7, pipeline 8.1
  probes: sample 1, pipeline 0
  tests: sample 11, pipeline 7
  rows only in the sample:
    debian 10, nginx-common (binary): fixed in 1.14.2-2+deb10u4
    debian 11, nginx-common (binary): fixed in 1.18.0-6.1
    debian 12, nginx-common (binary): fixed in 1.18.0-6.1
    debian 13, nginx-common (binary): fixed in 1.18.0-6.1
    ubuntu 18.04, nginx-common (binary): fixed in 1.14.0-0ubuntu1.9
    ubuntu 20.04, nginx-common (binary): fixed in 1.18.0-0ubuntu1.2
    ubuntu 22.04, nginx-common (binary): fixed in 1.18.0-6ubuntu9
    rhel 9, nginx-filesystem (binary): not_affected
    alpine 3.18, nginx (source): fixed in 1.20.1-r0
    alpine 3.19, nginx (source): fixed in 1.20.1-r0
    alpine 3.23, nginx (source): fixed in 1.20.1-r0
    any platform, nginx (product): fixed in 1.20.1
  rows only in the pipeline:
    debian 12, nginx (source): fixed in 1.18.0-6.1
    debian 13, nginx (source): fixed in 1.18.0-6.1
    debian 14, nginx (source): fixed in 1.18.0-6.1
    ubuntu 14.04, nginx (source): fixed in 1.4.6-1ubuntu3.9+esm2
    ubuntu 16.04, nginx (source): fixed in 1.10.3-0ubuntu0.16.04.5+esm1
    ubuntu 18.04, nginx (source): fixed in 1.14.0-0ubuntu1.9
    ubuntu 20.04, nginx (source): fixed in 1.18.0-0ubuntu1.2
    rhel 9, nginx (source): not_affected

CVE-2024-47176, what the files say differently:
  tier: sample T1, pipeline T3
  mitigations: sample 1, pipeline 0
  tests: sample 16, pipeline 9
  exposure:
    sample    (unit["cups-browsed.service"].enabled || unit["cups-browsed.service"].active || listening("udp", 631)) && (kv["/etc/cups/cups-browsed.conf"]["browseremoteprotocols"].exists(t, t.matches("(?i)(^|,)cups(,|$)")) || ("browseprotocols" in kv["/etc/cups/cups-browsed.conf"] && kv["/etc/cups/cups-browsed.conf"]["browseprotocols"].exists(t, t.matches("(?i)(^|,)cups(,|$)"))))
    pipeline  (unit["cups-browsed.service"].enabled || unit["cups-browsed.service"].active) && (!("browseremoteprotocols" in kv["/etc/cups/cups-browsed.conf"]) || "cups" in kv["/etc/cups/cups-browsed.conf"]["browseremoteprotocols"])
  rows only in the sample:
    debian 11, cups-filters (source): fixed in 1.28.7-1+deb11u3
    ubuntu 24.04, cups-filters (source): not_affected
  rows only in the pipeline:
    debian 14, cups-filters (source): fixed in 1.28.17-5
    ubuntu 16.04, cups-filters (source): fixed in 1.8.3-2ubuntu3.5+esm2
    ubuntu 18.04, cups-filters (source): fixed in 1.20.2-0ubuntu3.3+esm1

CVE-2024-6387, what the files say differently:
  tier: sample T1, pipeline T3
  tests: sample 14, pipeline 10
  exposure:
    sample    unit["ssh.service"].enabled || unit["sshd.service"].enabled || unit["ssh.socket"].enabled || unit["sshd.socket"].enabled || proc["sshd"].running
    pipeline  unit["ssh.service"].enabled || unit["sshd.service"].enabled || unit["ssh.socket"].enabled || proc["sshd"].running
  rows only in the sample:
    debian 11, openssh (source): not_affected
    ubuntu 20.04, openssh (source): not_affected
    alpine 3.18, openssh (source): fixed in 9.3_p2-r2
    alpine 3.19, openssh (source): fixed in 9.6_p1-r1
  rows only in the pipeline:
    debian 14, openssh (source): fixed in 1:9.7p1-7
    rhel 6, openssh (source): not_affected
    rhel 10, openssh (source): not_affected
    alpine 3.22, openssh (source): fixed in 9.8_p1-r0

# A case that no fixture covers: nginx.org's own package on Debian 12. Its name is also the name of Debian's source package.

$ provaset eval --detection $WORK/content/detections/CVE-2021-23017.json --facts $WORK/nginx-org.json
exit code 1
  [ok] the sample, which has a product row and rows on nginx-common: exposed

$ provaset eval --detection $WORK/www/pipeline/content/detections/CVE-2021-23017.json --facts $WORK/nginx-org.json
  [ok] the pipeline's detection does not take it for Debian's: version_unknown
```

What the differences mean:

- **CVE-2021-23017: no firm verdict on any of the five fixtures.** The pipeline had no row for Debian 10, Debian 11 or Alpine 3.19, and no product row, because the CVE record names the product in free text ("nginx web server, nginx plus"). It says `version_unknown`, which is honest and not useful.
- **CVE-2021-23017 on a package from nginx.org: no answer, where the sample has one.** The drafted row on the source package `nginx` is about Debian's build. Since engine 0.3.0 the scanner sees that this one is not Debian's and says so. Before, the row called it fixed, which was wrong.
- **CVE-2024-6387 and CVE-2024-47176: the same verdict on every fixture, with conditions that are not the same.** The fixtures do not cover what separates them. These cases were checked by hand with `provaset eval`, on Debian 12 with the affected package:

| Case | Sample | Pipeline |
| --- | --- | --- |
| cups-browsed runs, the file says `BrowseRemoteProtocols CUPS` in capitals | `exposed` | `affected_not_exposed` |
| cups-browsed runs, `BrowseRemoteProtocols dnssd` and `BrowseProtocols cups` | `exposed` | `affected_not_exposed` |
| cups-browsed was started by hand, the unit is disabled, UDP 631 is bound | `exposed` | `affected_not_exposed` |
| cups-browsed runs, no `BrowseRemoteProtocols` line | `affected_exposure_unknown` | `exposed` |
| sshd is started by `sshd.socket` only | `exposed` | `affected_not_exposed` |

The first, second, third and fifth hide an exposed host. They pass lint, their embedded tests and every lab fixture. Finding such mistakes is what the review is for, and why the release step wants a person's name.

The run ended with `demo: passed, 29 checks in 44 s`.
