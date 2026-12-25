import re, sys
raw = open(sys.argv[1]).read()
parts = re.split(r"^== (\d)\. (.*?)   \((\d+) s\)\n", raw, flags=re.M)
sec = {int(parts[i]): (parts[i+1], parts[i+3].strip("\n")) for i in range(1, len(parts), 4)}
last = sec[7][1].rsplit("\n\n\n", 1)
sec[7] = (sec[7][0], last[0]); final = last[1].strip()

def block(t):
    t = re.sub(r"\n{3,}", "\n\n", t.strip("\n"))
    return "```\n" + "\n".join(l.rstrip() for l in t.split("\n")) + "\n```\n"

def cut(t, start, end, note="..."):
    """Drop the lines after the one that starts with start and before the one that starts with end."""
    lines = t.split("\n"); out = []; skipping = False; found = 0
    for l in lines:
        if skipping and l.startswith(end):
            skipping = False
        if not skipping:
            out.append(l)
            if l.startswith(start) and not found:
                skipping = True; found = 1; out.append(note)
    assert found and not skipping, (start, end)
    return "\n".join(out)

s3 = sec[3][1]
s3 = cut(s3, "  loaded     7 detections", "WARNING: 3 of 3")
s3 = cut(s3, "target rootfs:/host (rootfs", "  PRIORITY  ID")
s3 = cut(s3, "      title: OpenSSH sshd signal", "  medium    CVE-2025-26465")
s3 = cut(s3, "      note: exposure could not be", "  counts: exposed 1")
i = s3.index("\nexit code 1", s3.index("target http://nginx-vuln-on"))
j = s3.index("      evidence: probe.p1.url")
s3 = s3[:j] + "..." + s3[i:]

doc = f"""# Demo

`make demo` runs the two loops of this project on one machine and checks every step. It needs Docker, the scanner image (`make docker`), git, openssl and a Python with the pipeline installed (`pip install -e "./pipeline[dev]"`). It takes about 50 seconds when the lab's fixture images are built.

```sh
make docker
make demo                      # DEMO_ARGS=--keep leaves everything in place for a look around
```

The text blocks below are the real output of a run on 25 December 2026, in order. They were shortened where a line says `...`. The script itself shortens long output and says how many lines it left out. In the output, `vscan` is `bin/vscan`, `vforge` is the command line of `pipeline/`, `$WORK` is a temporary directory and `<lab>` is the prefix of the containers that belong to the run. A line that starts with `#` explains the next command, and `[ok]` marks a check that passed. The script stops with exit code 1 at the first result that is not the expected one.

What the demo does not show: nothing here ran on GitHub, no live model was called, and no person reviewed anything. The reviewer in part 6 is a string that the script writes into a scratch clone.

## 1. Sign the content

The release step refuses content that no person has reviewed. For the lab there is an override that needs a key id starting with `dev-`. The script makes two releases, so that part 4 has an older one to offer.

{block(sec[1][1])}
## 2. Pull it from a directory and over HTTPS

The scanner does not accept plain http, so the script serves the content over TLS on 127.0.0.1, with a certificate from a CA that it makes for the run. `SSL_CERT_FILE` tells the scanner to trust that CA.

{block(sec[2][1])}
## 3. Scan from the pulled state, in the container

The service runs with `examples/host-rootfs/vscan.yaml`. Only `content.source` is changed. It runs as uid 65532, with a read-only root file system and no capabilities, and keeps its state in a named volume. The target is the unpacked file system of the `ssh-vuln` fixture.

{block(s3)}
## 4. What the scanner refuses

Every refusal is followed by two checks: content version 2 is still the active set, and a scan from it gives the findings it gave before. Exit code 3 means that the content could not be trusted.

{block(sec[4][1])}
Two results here are not refusals, by design. A damaged detection is skipped and named, because one bad file must not cost a scanner all other detections. Expired content is used and marked, because old checks are better than none. `--max-content-age` turns the second into a refusal.

## 5. The pipeline drafts three detections

The evidence and the model outputs are recordings. The outputs were written for the tests and not recorded from the API, so this shows that the pipeline works and nothing about the quality of real drafts. A local bare repository stands in for GitHub, so there is a branch and no pull request.

{block(sec[5][1])}
## 6. The review gate, a simulated review, a release

{block(sec[6][1])}
## 7. The pipeline's detections against the samples

Both sets are pulled content, and both scan the same 13 running fixtures. The verdicts of the samples are also compared with `lab/expected.yaml`. The script knows the differences below and the reason for each. A new one, or one that disappears, fails the demo.

{block(sec[7][1])}
What the differences mean:

- **CVE-2021-23017: no firm verdict on any of the five fixtures.** The pipeline had no row for Debian 10, Debian 11 or Alpine 3.19 and writes no product rows. It says `version_unknown`, which is honest and not useful.
- **CVE-2021-23017 on a package from nginx.org: a wrong verdict.** The drafted row on the source package `nginx` takes nginx.org's build for Debian's and calls it fixed. This is the known limit in `docs/LIMITS.md` section 7.1.
- **CVE-2024-6387 and CVE-2024-47176: the same verdict on every fixture, with conditions that are not the same.** The fixtures do not cover what separates them. These cases were checked by hand with `vscan eval`, on Debian 12 with the affected package:

| Case | Sample | Pipeline |
| --- | --- | --- |
| cups-browsed runs, the file says `BrowseRemoteProtocols CUPS` in capitals | `exposed` | `affected_not_exposed` |
| cups-browsed runs, `BrowseRemoteProtocols dnssd` and `BrowseProtocols cups` | `exposed` | `affected_not_exposed` |
| cups-browsed was started by hand, the unit is disabled, UDP 631 is bound | `exposed` | `affected_not_exposed` |
| cups-browsed runs, no `BrowseRemoteProtocols` line | `affected_exposure_unknown` | `exposed` |
| sshd is started by `sshd.socket` only | `exposed` | `affected_not_exposed` |

The first, second, third and fifth hide an exposed host. They pass lint, their embedded tests and every lab fixture. Finding such mistakes is what the review is for, and why the release step wants a person's name.

The run ended with `{final}`.
"""
open("docs/DEMO.md", "w").write(doc)
