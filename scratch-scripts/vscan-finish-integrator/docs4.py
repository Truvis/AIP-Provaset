import os
S = "/tmp/claude-0/s/972188543131/scratchpad/vscan-finish-integrator/"
def sub(path, pairs):
    text = open(path).read()
    for old, new in pairs:
        assert text.count(old) == 1, (path, text.count(old), old[:100])
        text = text.replace(old, new)
    open(path, "w").write(text)

text = open(S + "mkdemo.py").read()
a = text.index("What the differences mean:")
b = text.index("The run ended with")
text = text[:a] + """What the differences mean:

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

""" + text[b:]
open(S + "mkdemo.py", "w").write(text)

sub("docs/LIMITS.md", [
("- No model draft was made by a live call. The recorded drafts were written by hand for the tests. Nothing here shows how good real drafts are.",
 "- No model draft was made by a live call. The recorded drafts were written by a build agent that followed the production prompt. Nothing here shows how good real drafts are.\n- Passing every check is not the same as being right. The recorded drafts for CVE-2024-47176 and CVE-2024-6387 pass lint, their embedded tests and all lab fixtures, and still answer `affected_not_exposed` for four configurations that are exposed. `docs/DEMO.md` section 7 lists them."),
("- CVE-2023-4911 (glibc): version only, vulnerable on one fixture and fixed on others.",
 "- CVE-2023-4911 (glibc): version only, vulnerable on one Debian 11 fixture and fixed on the Debian 12 ones."),
])
sub("lab/README.md", [("@DRY@\n", "| `e2e.py --dry-run`, 14 fixtures, 134 checks | 24 s |\n| `selftest.py`, 7 fixtures, three harness runs | 43 s |\n| `selftest.py --all` | 71 s |\n")])
