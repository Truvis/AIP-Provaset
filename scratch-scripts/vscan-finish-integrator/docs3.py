def sub(path, pairs):
    text = open(path).read()
    for old, new in pairs:
        assert text.count(old) == 1, (path, text.count(old), old[:100])
        text = text.replace(old, new)
    open(path, "w").write(text)

sub("docs/LIMITS.md", [
("The lab proves each sample detection on a vulnerable, a fixed and a feature-off container, and that is all it proves.",
 "The lab proves three of the seven sample detections on vulnerable, fixed and feature-off containers (tier `T1`: CVE-2024-6387, CVE-2024-47176, CVE-2021-23017). The other four are checked on fewer states (section 7.3)."),
("- No time-to-coverage figure exists. The pipeline has not been run against the live CVE stream.",
 "- No time-to-coverage figure exists. The pipeline has not been run against the live CVE stream, and no live model call was made while it was built."),
("- **Exit code 1 means `exposed` or `potential` findings exist.** A scan",
 "- **Exit code 1 means `exposed` or `potential` findings exist**, also when another target could not be scanned. Exit code 2 without a finding can mean that a target failed. A scan"),
("| The reviewer is recorded | `provenance.reviewed_by` in the detection |",
 "| The reviewer is recorded, and nothing is released without one | `provenance.reviewed_by` in the detection. `vforge release` refuses a detection that names nobody. It checks that a name is there, not who wrote it |\n| Unreviewed detections are visible | The development override needs a `dev-` key. Every finding says whether its detection was reviewed |"),
])
text = open("docs/LIMITS.md").read().rstrip("\n") + """

## 7. Known gaps of this version

Found while the parts were put together. Each one can lead to a wrong or missing answer, or to work somebody has to do by hand.

### 7.1 Same-named packages from another source

A version row names a package, and the package database does not say which repository a package came from. nginx.org publishes a package called `nginx` for Debian and Ubuntu, and Debian's source package has the same name. The nginx.org build `1.20.0-1~bookworm` sorts above Debian's backported fix `1.18.0-6.1`, although upstream 1.20.0 is affected by CVE-2021-23017.

- The two nginx samples avoid this: their Debian and Ubuntu rows name `nginx-common`, which only the distribution builds, and CVE-2021-23017 also has a product row.
- **A detection drafted by the pipeline does not avoid it.** Its rows use the source package name of the feed. The drafted CVE-2021-23017 answers `not_affected` for the nginx.org build above on Debian 12, which is wrong. `make demo` shows it. A reviewer has to look for a popular third-party repository before merging rows (`content/README.md` has the checklist entry).
- The same can happen with any other software that has its own repository, for example the packages of the sudo project.

### 7.2 What the pipeline's rows miss

- No `product` rows. Software that was not installed from a distribution package gets no row, so it is `version_unknown` or not found.
- Only releases the feeds list on the day of the run. The Debian tracker drops a release at its end of life, so a detection drafted today has no row for Debian 11, and the scanner answers `version_unknown` there. Alpine releases come from the scope file.
- No model draft was made by a live call. The recorded drafts were written by hand for the tests. Nothing here shows how good real drafts are.
- `discover --source delta` does not come back to a changed record it could not fetch, or to candidates over `--limit`. It names them in `candidates.json`. Run those with `--source ids`.
- The pull request step was tested with a stand-in for `gh`, and publishing with a local bare repository. The three workflows in `.github/workflows` have never run on GitHub.

### 7.3 What the sample detections were not tested on

- CVE-2021-3156 (sudo): no fixture has sudo. It is only checked for not being reported.
- CVE-2022-41741 (nginx mp4): no fixture where it is exposed.
- CVE-2023-4911 (glibc): version only, vulnerable on one fixture and fixed on others.
- CVE-2025-26465 (OpenSSH client): no fixture where it is exposed and none with the fixed package. The condition is a per-user setting, so the usual answer is `affected_exposure_unknown`.
- Red Hat Enterprise Linux and Ubuntu rows: tested with embedded tests only. The one rpm fixture is Rocky Linux, which has no rows and gives `version_unknown`.
- All fixtures are amd64 containers with few packages. Nothing was tested on a real host, on another architecture, or over SSH against anything but Debian 12.

### 7.4 What the scanner's answers leave out

- **A row for a source package matches any binary built from it.** A host with only the OpenSSH client is version-affected by the sshd flaw CVE-2024-6387. The condition then says `affected_not_exposed` on a live scan and may say `affected_exposure_unknown` offline. The report names one matching binary, the one with the lowest version and among equals the first by name. For OpenSSH that is `openssh-client`, also when the server is installed.
- **Offline, a program that no package row covers has no version.** The file of an nginx.org or hand-built nginx is seen, its version command cannot run, and the answer is `version_unknown`. A program outside the places in `docs/SPEC.md` section 4 is not seen at all, live or offline.
- **Unset options are unknown.** A detection that looks up a key the configuration file does not set answers `affected_exposure_unknown` unless its author wrote down the default.
- **An http target is checked by few detections.** Only detections with a probe say anything about it, which is one of the seven samples. The report gives the number of the others and not their names.
- **A banner cannot show a backport.** A Debian 11 host with the fixed nginx answers `nginx/1.18.0` and is reported as `potential`.
- **A damaged detection is skipped, and the pull succeeds with exit code 0.** Whoever controls the content server can so withhold a detection from a scanner that does not hold it yet. The pull, the log and every report name the skipped detection. Watch `content.detections_skipped`.
- **A stopped scan returns at once, a connection attempt may linger.** The connection step of an SSH or docker target ends by its own limit of 15 seconds.
- **`docker:` targets are slow.** Every file and command is one `docker exec`, about 0.1 s each, so one fixture takes 1 to 9 seconds. The same scan takes about 1 second over SSH.
"""
open("docs/LIMITS.md", "w").write(text)

sub("lab/README.md", [
("| `test_e2e.py` | Unit tests of the harness logic and consistency checks of the files above. No Docker needed |\n",
 "| `test_e2e.py` | Unit tests of the harness logic and consistency checks of the files above. No Docker needed |\n| `demo.sh`, `demo_tools.py` | `make demo`: the signed content loop and the pipeline loop from start to end, with every refusal. `docs/DEMO.md` shows a run |\n"),
("| `cups-vuln` | Debian 12, cups-browsed 1.28.17-3,",
 "| `ssh-vuln-off` | `ssh-vuln` with `ssh.service` disabled and no sshd process | Affected and not exposed live. Offline nobody can say that no sshd runs, so the answer is `affected_exposure_unknown` |\n| `cups-vuln` | Debian 12, cups-browsed 1.28.17-3,"),
("The same without the directive, and one that is commented out |", "The same without the directive, and one that is commented out right after another directive |"),
("No fixture has sudo installed. CVE-2021-3156 is therefore only checked for not being reported.",
 "Three detections have fixtures for the vulnerable, the fixed and the feature-off state and are tier `T1`: CVE-2024-6387, CVE-2024-47176 and CVE-2021-23017. `test_e2e.py` checks that the fixtures a `T1` detection names are those three states.\n\nNo fixture has sudo installed. CVE-2021-3156 is therefore only checked for not being reported."),
("`docker` and `rootfs` cover all 13 fixtures,", "`docker` and `rootfs` cover all 14 fixtures,"),
("""Needs Docker with BuildKit, Python 3.11 or later and PyYAML.

```
make docker                 # the scanner image, vscan:dev
make content-release-dev    # content/index.json, signed with a development key
make e2e                    # builds bin/vscan and runs the harness

""", """Needs Docker with BuildKit and a Python 3.11 or later with the pipeline installed (`pip install -e "./pipeline[dev]"`). `e2e.py` alone needs PyYAML only.

```
make docker                 # the scanner image, vscan:dev
make e2e                    # builds bin/vscan, signs dist/content, runs the harness
make demo                   # the two loops

"""),
("""Useful options:

""", """`e2e.py` reads the signed content from `dist/content`, a git-ignored copy that `make content-release-dev` makes and `make e2e` renews. `--content` names another signed directory.

Useful options:

"""),
("""Measured on 25 December 2026 on 4 CPUs, base images present and builds cached. Other work ran on the machine, so times vary by about ten seconds.
""", """Measured on 25 December 2026 on 4 CPUs, base images present and builds cached.
"""),
("""| `e2e.py --dry-run`, 13 fixtures, 124 checks | 17 to 28 s |
| The same with `--jobs 1` | 42 s |
| `selftest.py`, 7 fixtures, three harness runs | 40 to 44 s |
| `selftest.py --all`, 13 fixtures | 53 s, about 25 s for each full run of the harness |
""", """| `make e2e`, 14 fixtures, all modes, 460 checks | 49 to 52 s |
| `make demo` | 51 s |
@DRY@
"""),
("""
A run with the real scanner takes longer than one with the stand-in, by the time the scans themselves take. It had not been measured with the parallel harness when this was written. The last trial before that, one fixture after the other, took 234 s.
""", """
The `docker:` scans take most of the time of a full run: each file and command is one `docker exec`.
"""),
])
