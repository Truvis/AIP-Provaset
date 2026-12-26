# Review of the first complete version

Four reviewers read and ran the code of commit `90f5b76` on 25 December 2026, each through one lens: correctness of verdicts, security, the pipeline and its use of the model API, and a newcomer who follows the documentation. This file lists every finding, what was decided, and the commit with the change.

52 findings: 1 critical, 11 high, 26 medium, 14 low. All were confirmed and all are fixed, two of them in part (see "What is left"). None was rejected. 51 were reproduced by the reviewer, and the reviewer marked security 10 as not reproduced.

The reviews and the fixes were made by model agents. No person has reviewed the changes, and the agent that fixed the code also wrote the tests for it.

"Test" names the test that covers the change. Tests in `internal/` are Go, those that start with `test_` are Python. For 43 changes in the scanner and the pipeline the fix was undone in a copy of the repository, one at a time, and the tests were run. 41 were noticed. The other two are under "What is left".

## Correctness

| # | Severity | Finding | Decision | Commit | Test |
| --- | --- | --- | --- | --- | --- |
| 1 | high | A path in a closed directory was reported as "does not exist" over ssh and docker (`internal/collect/remotefs.go`) | Fixed. When `readlink -f` fails, `stat` names the cause. Only "No such file" is an absence, everything else is unknown. | `2c91b58` | TestPathInAClosedDirectoryIsUnknown |
| 2 | high | The first row whose package is installed ended the search (`internal/eval/applicability.go`) | Fixed. Every installed package that a row names is decided and the worst answer wins. First match counts among rows for one package only. | `a10bfa5` | packages_test.go |
| 3 | high | A product row overrode a distribution build that no row covers (`internal/eval/applicability.go`) | Fixed. Product rows are read last. For a build from a distribution package without a row, an affected upstream version gives `version_unknown` with a note. | `a10bfa5` | TestProductRowAndPackagedBuilds |
| 4 | high | An apostrophe in a Lua comment swallowed nginx directives (`internal/collect/nginx.go`) | Fixed. The skipper lexes Lua: comments, long brackets, strings that end at a newline. A block it cannot lex makes the fact unknown. | `2c91b58` | TestNginxParser (lua cases) |
| 5 | high | `rpm -qa` skipped damaged headers and the short list was accepted (`internal/collect/pkg_rpm.go`) | Fixed. A line on standard error that starts with `error:` makes `pkg` unknown with that line as the reason. | `d91cab0` | TestRPMErrorsOnStderr |
| 6 | medium | The version of a source rpm has no epoch and sorted too low (`internal/collect/pkg_rpm.go`) | Fixed. The epoch comes from a sibling package of the same build. Without one, a bound with an epoch gives `version_unknown`. | `d91cab0`, `a10bfa5` | TestSourceEpochFromASibling, TestSourceVersionWithoutEpoch |
| 7 | medium | A package left over from an old release made a patched host exposed (`internal/eval/applicability.go`) | Fixed in part. A source row may list `binaries`, and CVE-2023-4911 does. Without the list the host is still reported, and a note names the old package as the cause. `docs/LIMITS.md` 7.4 has the rest. | `a10bfa5` | packages_test.go |
| 8 | medium | nginx started with `-c` or `-p` was judged by the default file (`internal/collect/nginx.go`) | Fixed. The command line of the running master names the file that is read. Where the process cannot be seen the limit is documented. | `2c91b58` | TestNginxRunningConfiguration |
| 9 | medium | Lines after `Match all` in sshd_config were skipped (`internal/collect/sshd.go`) | Fixed. They are read. The rule differs from the proposed one: with `sshd -T` in the lab image, a keyword that is allowed in a Match block replaces the global value, and only the others keep the first one. | `2c91b58` | TestSSHDMatchAll |
| 10 | medium | An empty package database counted as "nothing installed" (`internal/collect/pkg.go`) | Fixed. `pkg` is unknown, for dpkg, apk and rpm. | `d91cab0` | TestEmptyPackageDatabaseIsUnknown |
| 11 | medium | A key in two sections of an `equals` file got the wrong value (`internal/collect/kv.go`) | Fixed. Each section has its own key `section.key`. The plain key is unknown when two sections set it. | `2c91b58`, `a10bfa5` | TestParseKV (sections) |
| 12 | medium | Lint did not check version bounds and releases (`internal/eval/lint.go`) | Fixed. New errors `row_bounds` and `row_release`, new warning `row_unreachable`. | `a10bfa5` | TestLintRows |
| 13 | medium | `[!...]` in an Include pattern matched the wrong files (`internal/collect/collector.go`) | Fixed. The pattern is translated. A bracket form that Go cannot express makes the fact unknown. | `2c91b58` | TestGlobBrackets |
| 14 | low | A row that could not be checked did not stop `not_affected` (`internal/eval/applicability.go`) | Fixed. The answer is `version_unknown` with the missing facts, unless another package is affected. | `a10bfa5` | TestRowPlatformMatching |

## Security

| # | Severity | Finding | Decision | Commit | Test |
| --- | --- | --- | --- | --- | --- |
| 1 | high | A crafted rpm database crashed or exhausted the scanner (`internal/collect/pkg_rpm.go`) | Fixed. The database is read in a process of its own with limits on memory, CPU, time and package count. Any way it ends early gives `pkg` unknown for that target. | `d91cab0` | TestHostileRPMDatabases |
| 2 | high | An SSH server that never answers `exec` hung the scan (`internal/collect/ssh.go`) | Fixed. The request runs under the context and closes the connection when it ends. A guard in `scan` bounds every transport. | `39c8d48` | ssh_test.go, TestStuckTransportDoesNotHoldTheScan |
| 3 | medium | Another index with the same version was accepted (`internal/content/pull.go`) | Fixed. The state holds the digest of the accepted index. Every signing run takes a version above the default branch and above the pending release. | `2926df0`, `aac5690`, `e8f2234` | TestNegativeOtherIndexWithTheSameVersion, test_a_pending_release_counts |
| 4 | medium | Configuration values reached reports and redaction missed names (`internal/eval/evidence.go`) | Fixed. Evidence for `nginx.directives` holds names and contexts. The redaction list is wider and matches parts of a name. | `a10bfa5`, `2c91b58` | TestCollectDebianOffline, bounds_test.go |
| 5 | medium | The signing job ran a dozen unpinned packages next to the key (`.github/workflows/content-release.yml`) | Fixed. Three jobs: build the index without secrets, sign with `cryptography` alone, publish without the key. Packages are pinned by hash, actions by commit. The signer compares the index with the reviewed files first. The key leaves the environment when it is read. | `e8f2234`, `aac5690` | test_release.py, test_check_packaging.py |
| 6 | medium | Nested compression passed the size cap (`pipeline/provaforge/fetch.py`) | Fixed. The request asks for gzip, one layer is accepted, and it is unpacked in pieces that cannot pass the cap. | `781d8e5` | test_a_compressed_bomb_stays_within_the_cap |
| 7 | medium | Dot segments and redirects got around the path rules (`pipeline/provaforge/config.py`) | Fixed. Dot segments are refused, the rule sees the path that is sent, and it applies to each redirect. Evidence carries the address that answered. | `781d8e5` | test_a_path_that_climbs_out_of_a_rule_is_refused, test_a_redirect_has_to_match_a_path_rule_too |
| 8 | medium | The release believed the previous index without its signature (`pipeline/provaforge/release.py`) | Fixed. It has to verify against `content/keys`. `--accept-unverified-previous` is for the first release after a key was removed. A version over 1,000,000 is refused. | `aac5690` | test_the_previous_index_is_believed_only_with_its_signature |
| 9 | medium | Target data within the caps could use over 1 GB (`internal/collect/pkg.go`) | Fixed. At most 100,000 packages and 16 MB of nginx configuration, databases read as a stream, only the packages an expression names are handed to it. GOMEMLIMIT in the image, a memory limit in every compose file. | `d91cab0`, `2c91b58`, `a10bfa5`, `15c55b9` | TestPackageCountIsBounded, check_packaging.py |
| 10 | medium | The release workflow started on a push to any branch (`.github/workflows/content-release.yml`) | Fixed. Not reproducible here, because nothing runs on GitHub. Fixed by reading: `branches: [main]`, the runbook asks for an environment limited to the default branch with reviewers, and the wrong sentence in `docs/SECURITY.md` 2.3 is corrected. | `e8f2234` | test_check_packaging.py (release on every branch) |
| 11 | low | `matches()` was not bounded in CPU time (`internal/eval/env.go`) | Fixed. Patterns must be literals of at most 1000 instructions, the price counts the program size, and a detection has 10 seconds. | `a10bfa5` | TestMatchesPatternIsBounded |
| 12 | low | An odd charset or deep JSON ended the whole batch (`pipeline/provaforge/research.py`) | Fixed. A short list of charsets, deep JSON is an ordinary parse error, and an unexpected exception costs one CVE. `run.json` is always written. | `781d8e5`, `aac5690` | test_a_charset_a_page_names_cannot_break_the_decoder, test_an_unexpected_error_costs_one_cve_and_run_json_is_written |
| 13 | low | JSON output carried C1 controls and bidirectional overrides (`internal/report/report.go`) | Fixed. They are escaped in the report and in the output of `facts`, `eval` and `content status`. | `20c3c75` | TestEncodeJSONEscapesWhatATerminalWouldAct |
| 14 | low | The title of a CVE record was raw Markdown in the pull request (`pipeline/provaforge/publish.py`) | Fixed. Fetched and drafted text is in code blocks with a fence longer than any run of backticks in it. | `aac5690` | test_fetched_text_is_inert_in_the_pull_request |

## Pipeline and model API

| # | Severity | Finding | Decision | Commit | Test |
| --- | --- | --- | --- | --- | --- |
| 1 | critical | Rows of several packages hid each other (`pipeline/provaforge/rows.py`) | Fixed. The engine decides every package (correctness 2). The pipeline keeps the rows of packages in scope and names the others. | `a10bfa5`, `781d8e5` | test_a_cve_in_many_packages_gives_rows_for_the_scope_only |
| 2 | high | Module builds were compared with the mainline fix (`pipeline/provaforge/feeds/redhat.py`) | Fixed. The engine answers `version_unknown` for a release with `.module`. The streams are listed for the reviewer. The mainline row stays, because it is right for the mainline package. | `a10bfa5`, `781d8e5` | packages_test.go, test_a_module_build_has_no_row_and_is_named |
| 3 | high | A draft could compare versions without `vercmp()` (`pipeline/provaforge/catalogue.py`) | Fixed. No version, source version, release or product can be read, and no file that states the release can be requested. Of `pkg` only `"name" in pkg` is allowed. | `781d8e5` | test_a_draft_cannot_read_a_version (14 forms) |
| 4 | high | Two drafts with another `kv` format counted as agreeing (`pipeline/provaforge/extract.py`) | Fixed. Whole requests are compared. | `781d8e5` | test_a_different_kv_format_is_a_disagreement |
| 5 | high | Evidence was cut without a word (`pipeline/provaforge/prompt.py`) | Fixed. Passages around the CVE id are kept, only a document that does not fit is left out, and both are named in the prompt, `status.json`, the report and the pull request. Quotes are checked against what was sent. | `781d8e5`, `aac5690` | test_the_passage_about_the_cve_is_kept_wherever_it_is, test_what_did_not_fit_is_named_and_cannot_be_quoted |
| 6 | medium | A mistyped scanner path switched lint off (`pipeline/provaforge/assemble.py`) | Fixed. It is an error. `publish` refuses an unlinted detection without `--allow-unlinted`, and `release` with any key that is not a development key. | `781d8e5`, `aac5690` | test_a_scanner_that_is_named_but_missing_is_an_error, test_a_detection_that_no_scanner_has_seen_is_refused |
| 7 | medium | `assemble` trusted `extraction.json` (`pipeline/provaforge/assemble.py`) | Fixed. The accepted run is validated again and carries a digest of its evidence. `--accept` does the same. | `781d8e5` | test_an_edited_draft_is_not_assembled, test_a_draft_of_older_evidence_is_not_assembled |
| 8 | medium | `publish` did not compare the file with the report (`pipeline/provaforge/publish.py`) | Fixed. One read, one digest, and it has to match. | `aac5690` | test_only_the_checked_bytes_are_published |
| 9 | medium | A malformed URL ended the batch (`pipeline/provaforge/feeds/cve.py`) | Fixed. One helper parses URLs, the fetcher reports them as failures, and `discover` and `run` go on after an unexpected error. | `781d8e5`, `aac5690` | test_an_unusable_url_is_a_fetch_error, test_malformed_references_do_not_stop_the_stage |
| 10 | medium | A failed feed looked like a feed without an entry (`pipeline/provaforge/research.py`) | Fixed. It stops the CVE before the model is asked. `--allow-missing-feeds` goes on, and the gap is in the report and the pull request. | `781d8e5`, `aac5690` | test_a_feed_that_failed_is_not_the_same_as_no_entry, test_a_missing_feed_ends_a_cve_before_the_model_is_asked |
| 11 | medium | Ubuntu releases that OSV leaves out had no row and no note (`pipeline/provaforge/feeds/osv.py`) | Fixed in part. Each supported release without an entry is listed for the reviewer, and `docs/LIMITS.md` 7.2 has the limit. Reading the status from Canonical itself is not done: see below. | `781d8e5` | test_an_ubuntu_release_without_an_entry_is_listed |
| 12 | medium | Current F5 records gave no product row, and `changes` was ignored (`pipeline/provaforge/feeds/cve.py`) | Fixed. "NGINX Open Source" is in the default scope, a near miss is listed, every range is a row, and `changes` inside a range are followed. | `781d8e5` | test_the_current_nginx_product_name_is_known_and_a_near_miss_is_listed, test_changes_inside_a_range_are_followed |
| 13 | low | Two fixed builds for one RHEL release dropped the row (`pipeline/provaforge/feeds/redhat.py`) | Fixed. The higher one in rpm order is the bound, and the other is noted. | `781d8e5` | test_redhat_two_fixed_builds_for_one_release_give_the_higher_one, test_rpm_order |
| 14 | low | The evidence was billed in full twice (`pipeline/provaforge/model/anthropic_backend.py`) | Fixed. A second cache breakpoint on the user message. The saving is computed from list prices and has not been measured, because no live call was made. | `781d8e5` | test_stable_prefix_is_cached_and_evidence_comes_last |

## Newcomer

| # | Severity | Finding | Decision | Commit | Test |
| --- | --- | --- | --- | --- | --- |
| 1 | medium | `make pytest PYTHON=.venv/bin/python` failed (`Makefile`) | Fixed. The target runs from the root. | `e8f2234` | run with an active environment and with a relative path |
| 2 | medium | Two compose files could not load development content (`examples/ssh/docker-compose.yml`) | Fixed. All of them mount a content directory at `/content`. The README and `examples/README.md` say how to use it. | `15c55b9` | check_packaging.py, and the root file was started with `dist/content` |
| 3 | medium | `scan --output` found an unwritable path after the scan (`cmd/provaset/scan.go`) | Fixed. The path is checked first. If writing fails at the end all the same, the report goes to standard output. | `20c3c75` | cmd/provaset tests |
| 4 | low | `provaset run` idled without a trust directory (`cmd/provaset/service.go`) | Fixed. Exit code 2 at the start, and a failed pull logs the time of the next one. | `20c3c75` | cmd/provaset tests |
| 5 | low | `make check-packaging` read git-ignored files (`.github/scripts/check_packaging.py`) | Fixed. The list comes from git. A key that could be committed is still found. | `e8f2234` | test_files_that_git_ignores_are_not_part_of_the_repository |
| 6 | low | The README's own command wrote an unignored report (`.gitignore`) | Fixed. It writes to `reports/`, and `/report*.json` and `/report*.txt` are ignored. | `15c55b9` | none, checked by hand |
| 7 | low | The target error left out `http://` and `https://` (`internal/collect/collect.go`) | Fixed. The message names every form the command accepts. | `20c3c75` | cmd/provaset tests |
| 8 | low | Configuration mistakes were reported with Go type names (`cmd/provaset/config.go`) | Fixed. Line, key and section, and what to write. Function names are gone from messages. | `20c3c75` | cmd/provaset tests |
| 9 | low | No word on `make docker` behind a proxy (`README.md`) | Fixed. The README has the command, and `lab/README.md` points to it. | `15c55b9` | the command was used for the build in this review |
| 10 | low | `make demo` with `--keep` did not say how to clean up (`lab/demo.sh`) | Fixed. It prints the exact commands. They do not use `--purge`, which removes the lab containers of everybody on the machine. | `15c55b9` | the printed commands were run and left nothing |

## Where the fix differs from the proposal

- **Correctness 9.** The proposal was "first value wins" after `Match all`. The real `sshd -T` in the lab image does something else, and the parser follows it.
- **Correctness 3.** The proposal was that a product row never decides when a package ships the product. That would have lost the packages of nginx.org. A row for the platform that names the distribution's own package shows that the installed one is another build, and then the product row decides.
- **Pipeline 2.** The mainline row is kept. Dropping it would have cost the answer for the ordinary package.
- **Security 5.** The proposal was a lock file and a smaller module. The signer also compares the index with the reviewed files, because the job that builds the index still runs foreign code.
- **Newcomer 10.** The proposal used `lab/e2e.py --purge`. The printed commands name this run only.

## What is left

- **Correctness 7.** A leftover package without a `binaries` list still makes a patched host affected, with a note that names it. The pipeline does not write `binaries`: OSV lists every binary of a source package and not the ones that carry the flaw.
- **Pipeline 11.** An Ubuntu release that is not affected still has no row. A reviewer has to add it. Canonical's own data states it, and reading that feed is new work.
- **Security 1, one detail.** The reader waits until the goroutine of the rpm library is gone before it says that the list is complete. Without the wait a crash could in theory look like a short list. The race did not show in 30 repetitions of the test without the wait, so no test proves this line.
- **Pipeline 3, one detail.** The list of members that carry a version exists for the message. Without it the same expressions are refused as unknown fields, so undoing it alone fails no test.
- **Pipeline 14.** The cached second request has not been seen on a live call.
- **The workflows have never run on GitHub.** The shell steps of `content-release` were run in order in local clones, with copies in place of the artifact steps and a stand-in for `gh`: a first release, a second and a third while the first was not merged, a merge, an `unrevoke`, hostile input, a missing key and a key that is not committed.
- **The limits that the project lead accepted** stay as they are, above all the same-named third-party package in `docs/LIMITS.md` 7.1.

# Review of the coverage work

Two reviewers, both model agents, read and ran commit `ba81d08` on 25 December 2026: one looked at the correctness of the version rows and of the readers of server settings, one at security. They reported 33 findings: 1 critical, 10 high, 14 medium, 8 low. A third model agent made the fixes, wrote the tests for them and wrote this record. No person has checked any of it.

Each finding was looked at before it was fixed. No finding turned out to be wrong, but they were not all shown in the same way. The column "Shown with" says how:

- *program*: the behaviour was seen with the real server or tool in a container.
- *scanner*: the old scanner or the old pipeline gave the wrong result on a container, on facts or files of the reviewer, or on real feed data.
- *files*: only a test with files made for it shows it. The program itself was not run.
- *source*: read in the source of the program. It was not run.

The fixes were tested by breaking them in a copy of the repository, 159 breaks, one at a time. 17 were not noticed at first. 15 of them led to a new or stricter test, and two were lines without any effect, which were removed.

## Coverage: correctness

| # | Severity | Finding | Shown with | Decision | Commit | Test |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | critical | With a running kernel that no installed package accounts for, the kernel on disk was judged and its CVEs counted as not affected (`internal/rows/host.go`, `internal/eval/applicability.go`) | scanner | Fixed. Such a kernel is named in `not_checked`, the report is incomplete, and no kernel on disk is judged in its place. When only its package is known, a fix on disk gives `version_unknown`. | `9d47ad9`, `d831d70` | TestWhich, TestTheKernelThatRunsDecides, lab fixture `kernel` |
| 2 | high | RHEL hosts with only `kernel-uki-virt` got no kernel answer (`internal/kernels/kernels.go`) | scanner | Fixed. It is a kernel image. Modules without a known image are named. No such host was scanned, only its facts. | `9d47ad9` | TestWhich, TestTheKernelThatRunsDecides |
| 3 | high | A detection whose row was set aside hid the feed row that says affected (`internal/scan/rows.go`) | scanner | Fixed. A detection takes only the packages from the feed that its own rows were compared with. | `9d47ad9` | TestDecides, TestRowsThatAreSetAside |
| 4 | high | Detections called packages from Debian backports not affected (`internal/eval/applicability.go`) | scanner | Fixed. They are `version_unknown` with a note, as in version rows. | `9d47ad9` | TestBackportsAreNotDecided |
| 5 | high | Statements of Red Hat that name only binary packages were dropped (`pipeline/provaforge/feeds/redhat_vex.py`) | scanner | Fixed. A line of a rows file can be about a binary package. With bundles made from the real archive, the four CVEs of the reviewer are now listed. `docs/LIMITS.md` 7.5 has what is still assumed. | `086d05f` | test_a_list_without_sources_is_about_binary_packages, test_an_advisory_without_sources_is_about_binary_packages, TestLinesAboutBinaryPackages |
| 6 | high | PHP-FPM pools: the last of two lines counted, the server takes the first (`internal/collect/php.go`) | program | Fixed after recordings of PHP-FPM 8.2. | `dabca62` | TestPHPFPMOracle |
| 7 | high | Squid: other names of a directive were not known (`internal/collect/directives.go`) | program | Fixed for the names in Squid's own configuration source. | `dabca62` | TestSquidNames |
| 8 | medium | A running kernel whose source has no rows was not mentioned (`internal/rows/host.go`) | scanner | Fixed. It is in `not_checked`. | `9d47ad9` | TestTheKernelThatRunsDecides |
| 9 | medium | A second Redis or Tomcat with a configuration of its own was not noticed (`internal/collect/directives.go`, `xmlconf.go`) | program for Redis, files for Tomcat | Fixed. The fact is unknown and names the other file. | `dabca62` | TestSecondRedis, TestTomcatRunsElsewhere |
| 10 | medium | `PHP_INI_SCAN_DIR` and `PHPRC` were ignored for PHP inside Apache (`internal/collect/php.go`) | program | Fixed. Both are followed. | `dabca62` | TestPHPInApacheReadsOtherFiles |
| 11 | medium | mongod: options with one dash and the older `net.ssl` names were not seen (`internal/collect/treeconf.go`) | program | Fixed after recordings of mongod 7.0. | `dabca62` | TestMongodOlderNames, TestMongodOracle |
| 12 | medium | `/usr/local/lib/modprobe.d` counted where modprobe does not read it (`internal/collect/kmod.go`) | program | Fixed. kmod 28 of Debian 11 does not read it, kmod 30 of Debian 12 does. That 29 is the first version comes from kmod's list of changes. | `dabca62` | TestModprobeLocalDirectory |
| 13 | medium | `module_blacklist` was read more generously than the kernel does (`internal/collect/kernel.go`) | source | Changed to what the source of the kernel says: the last one replaces the others, and names are compared byte by byte. No kernel was started with it. | `dabca62` | TestKmod |
| 14 | medium | docker: `-H` with the address attached was not seen (`internal/collect/treeconf.go`) | program | Fixed after recordings of dockerd. | `dabca62` | TestDockerShortOptions |
| 15 | medium | Samba: shares of `net usershare` gave an empty list (`internal/collect/ini.go`) | program | Fixed. The shares are unknown when such files can exist and are not read. | `dabca62` | TestSambaUserShares |
| 16 | medium | Samba, Airflow and Grafana: the environment can name another file (`internal/collect/ini.go`, `launch.go`) | program for Samba, files for the others | Fixed. The file is followed, or the fact is unknown. | `dabca62` | TestConfigurationNamedByTheEnvironment |
| 17 | medium | The version of an update did not end all findings of its group (`internal/report/updates.go`) | scanner | Fixed. Versions are compared with the scheme of the package. | `9d47ad9` | TestUpdateEndsAllItsFindings |
| 18 | low | `setting_on` read words as on that PHP reads as off (`internal/collect/php.go`) | program | Fixed. A word that PHP does not know makes the setting unknown. | `dabca62` | TestPHPSwitchWords |
| 19 | low | `php_admin_value[extension]` replaced the list of extensions (`internal/collect/php.go`) | program | Fixed. It adds to it. | `dabca62` | TestPHPFPMOracle |
| 20 | low | httpd: a line that ends in two backslashes is continued by the server (`internal/collect/httpd.go`) | program | Fixed after recordings of Apache 2.4. | `dabca62` | TestHTTPDOracle |
| 21 | low | `APACHE_ARGUMENTS` in the unit, and `php.ini` below `/usr/local`, were read as "not set" (`internal/collect/httpd.go`, `php.go`) | files | Fixed. Both are read. | `dabca62` | TestHTTPDDoubt, TestPHPBelowUsrLocal |
| 22 | low | `linux-ftpd` counted as a kernel, and old releases had no end of support (`internal/kernels/kernels.go`, `content/platforms.json`) | scanner | Fixed. Kernel sources are told by a pattern that was tested on all names in the bundles. 42 ended releases were added with the dates of the distributions' pages. | `9d47ad9`, `086d05f` | TestLinuxSources, TestReleasesOfThePlatformTable, test_the_platform_table_of_the_repository_has_no_gaps |

## Coverage: security

| # | Severity | Finding | Shown with | Decision | Commit | Test |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | high | An ordinary account on the target could turn "exposed" into "not exposed" for Apache and PHP-FPM (`internal/collect/httpd.go`, `php.go`) | scanner | Fixed for the readers that follow a process. Only a process of the account that runs the services names the file, two that differ make the fact unknown, and the evidence names the file. | `dabca62` | TestProcessesOfOrdinaryAccounts, TestFactsNameTheFile |
| 2 | high | 1 KB of configuration used up all memory and killed the scanner (`internal/collect/httpd.go`, `directives.go` and more) | scanner | The reported cases are fixed. One request parses at most 16 MB of text and puts at most 4 MB of values together. The files that ended the old scanner within 11 seconds now peak at 30 to 73 MB. The proposed process per target was not built, so a case that nobody has found can still cost a whole round. | `dabca62` | TestHostileConfigurationsStaySmall, TestHostileCatalinaJar, TestModuleListsAreNotKept |
| 3 | high | Credentials reached the facts and the reports (`internal/collect/conf.go`, `directives.go`) | scanner | Fixed for the forms the reviewer listed and some that are close to them. This is a list of known forms. A credential in a form that is not on it still gets through. | `dabca62` | TestSecretsOfOrdinarySettings |
| 4 | high | The gate of the change report passed a batch that switches off every finding (`pipeline/provaforge/bundles/report.py`) | scanner | Fixed for the reviewer's batch. New fixes count as changes. Fixes in older versions, lower severities and entries that left the KEV data are listed and close the gate at 1%. That number is a guess: no two real batches of different days were compared. A false fix in the newest version of a package is not conspicuous. | `086d05f` | test_the_gate_closes_when_every_open_row_gets_a_fix, test_a_hundredth_of_fixes_in_older_versions_closes_the_gate, test_lower_severities_are_listed_and_close_the_gate, test_entries_that_leave_the_exploited_list_are_named_and_close_the_gate |
| 5 | medium | The collection of a timed-out target went on for ever (`internal/scan/host.go`) | scanner | Fixed for the three readers that were reported: Postfix, `php.ini` and the ini files of Grafana. The readers look at the time of their target, and none of the reported files takes more than linear time any more. | `dabca62` | TestReadersStopWithTheirTarget |
| 6 | medium | A `feed_time` in the future was accepted and then kept every correct update away (`pipeline/provaforge/bundles/build.py`, `internal/content/bundles.go`) | scanner | Fixed in the pipeline, the release step, the signer and the scanner. In a test, a scanner that already took one recovers with the next correct file. | `086d05f` | test_a_feed_from_the_future_is_left_out, test_data_from_the_future_is_not_released, TestFeedTimeInTheFuture |
| 7 | medium | A bundle that the index took out came back from the last known good set (`internal/content/bundles.go`) | scanner | Fixed. Only the active set gives a last good copy. | `086d05f` | TestRemovedCopyStaysGone |
| 8 | medium | Extended tar headers went around the size limit for members (`pipeline/provaforge/bundles/archive.py`) | scanner | Fixed. 64 KB for a header, no sparse files, and lack of memory is a failure of one feed. | `086d05f` | test_the_headers_of_an_archive_cannot_fill_the_memory, test_an_archive_with_long_names_is_read_and_a_sparse_one_is_not |
| 9 | low | A path that moves to another feed lost its data when the new feed was older by a second (`internal/content/bundles.go`) | scanner | Fixed. Times of different feeds are not compared. | `086d05f` | TestPathMovesToAnotherFeed |
| 10 | low | `--drop-bundle` deleted a file outside the content directory (`pipeline/provaforge/release.py`) | scanner | Fixed. The option for an unverified index stands in for the signature and not for the form. | `086d05f`, test in `23d6f08` | test_an_edited_previous_index_is_not_taken_with_other_paths |
| 11 | low | The signer accepted revocations nobody asked for, any expiry and repeated names (`pipeline/provaforge/signing.py`) | scanner | Fixed in the signer, and for repeated names in the scanner too. The changed workflow has not run on GitHub. | `086d05f` | test_the_signer_does_not_take_the_index_at_its_word, test_the_signer_refuses_names_that_stand_twice, test_the_signer_takes_what_a_pending_release_revokes, TestNegativeRepeatedNameInIndex |

## Coverage: expectations that changed

These tests expected something else before. A reader should look at them first, because a changed expectation can also hide a mistake:

- `internal/rows/host_test.go`: a host whose running kernel is not in the package list was expected to get the CVEs of the kernel on disk (correctness 1).
- TestDecidedByModuleStream was removed. It held the rule of correctness 3. TestDecides and TestRowsThatAreSetAside replace it.
- TestTomcatRunsElsewhere: a second instance with a file of its own gives unknown (correctness 9).
- TestKmod: `module_blacklist=algif-aead` does not block `algif_aead` (correctness 13).
- TestMongodOracle: nine recorded cases without a clear answer in place of five, because recordings were added.
- The golden report and `schema/testdata/valid/report.rows.json` have the ecosystem of a package and another sentence about the kernel.
- `test_an_index_is_built_in_one_place_and_signed_in_another` names the id it revokes (security 11).
- `lab/coverage.yaml`: two CVEs of the kernel package in the fixture `kernel` are expected offline only, because a container runs the kernel of the machine below it. Live, the report has to say so. In exchange the lab compares `not_checked` for every fixture.

## Coverage: found while the fixes were checked

- After `086d05f` one test file of the pipeline did not run at all, because a test was put between a decorator and its function. The full run showed it, and `23d6f08` repairs it.
- With the race detector on a busy machine two cases of TestHostileConfigurationsStaySmall took longer than their 20 seconds. The scrubber ran its slowest expression over text that cannot match. `8f28289` avoids that. The limit of the test is the same.
- A Squid switch that is set more than 2000 times was read from a cut list. It is unknown now (`8f28289`, TestSquidNames).

## What is left after the coverage review

- **A process per target** (security 2), the source of the kernel (correctness 13) and the 1% of the gate (security 4), as said above.
- **Kernels.** A host that runs a kernel of another vendor and has no kernel package of its distribution looks like a container, and the report says nothing about its kernel (`docs/LIMITS.md` 7.5).
- **Red Hat's lists** that name a source and binary packages of another source (correctness 5).
- **RHEL 6** has no `/etc/os-release`, so its line in the platform table helps only where somebody added the file.
- **Tests with a time limit.** TestMatchesRunTimeCost, which is older than this work, and TestHostileConfigurationsStaySmall measure time on the clock. With the race detector they can fail on a machine that is busy with other work.
- **No real host was scanned.** Everything ran in containers and on facts made by hand.

# Review of the engine: the attack on engine 0.3.0

A model agent attacked commit `99841df` on 25 December 2026 with feeds of the same day (69 files, 2.59 million rows), official images, 50,000 builds of packages from the archives of Debian, Ubuntu and Red Hat, and containers with a real systemd. It looked for a firm "not affected" or "not exposed" on a machine that is affected or exposed. 17 findings: 1 critical, 7 high, 7 medium, 2 low.

All 17 were reproduced again before the fix, those of the rows with the same feeds, those of the start places in a container of Debian 12 where the program answered on its port. None was refuted. All are fixed, one of them in part (15). A model agent made the fixes and wrote the tests. No person has reviewed them.

"Fails before" says how it was checked that a test fails without the fix: the new tests were run against the older files. `1` to `5` and `12`: 28 failures. `6`, `9` to `11`, `15`: 56 failures. The others were not run that way, and their old behaviour was seen in the reproduction only.

| # | Severity | Finding | Decision | Commit | Test |
| --- | --- | --- | --- | --- | --- |
| 1 | critical | `2.14.2-1+ubuntu22.04`, a package of Icinga, counted as Ubuntu's own (`internal/origin/origin.go`) | Fixed. The form of the mark, or the version of the software together with Ubuntu's convention, has to be one that Ubuntu published. The version alone would not do: Ubuntu 24.04 has Icinga 2.14.2 too. Of 3,721 versions with a mark, 26 would be refused if the feed did not have them yet. | `37b721f` | TestCounterexamples |
| 2 | high | A third-party `~bpo13+1` and a fix of another upstream series were believed (`origin.go`) | Fixed in `internal/origin/lineage.go`. The versions that the feeds name have to show that a build came after the fix. The mark `~bpo` itself is still taken at its word, which changes nothing any more: the version behind it goes through the same test. | `37b721f` | TestCounterexamples, TestBuildsOfTheRelease, TestAnswer |
| 3 | high | A stable update was taken to bring its fix from upstream when other rows said otherwise (`origin.go`) | Fixed as proposed, and also when a release has this version without a fix, or has patched it before. | `37b721f` | TestCounterexamples |
| 4 | high | "Never affected" of RHEL 9 cleared a package kept from 9.6 (`origin.go`) | Fixed for packages whose tag names the minor release, and the same for Debian and Alpine. 27 pairs before, 0 now. A package with a plain `el9` tells nothing (`docs/LIMITS.md` 7.1). | `37b721f`, `0307ed0`, `8ce07aa` | TestCounterexamples |
| 5 | medium | A build of Alpine 3.23 counted as one of 3.22 (`origin.go`) | Fixed as proposed. | `37b721f` | TestCounterexamples |
| 6 | high | Scripts named `start`, `service` or `startup.sh` were dropped (`internal/collect/places.go`) | Fixed. The file decides whether a name is the command of the system. | `d654d5d` | TestStartPlacesThatWereMissed |
| 7 | high | An old file time or a new worker hid a changed configuration (`internal/collect/instconf.go`) | Fixed. The time of the last change in the kernel counts too, and only systemd tells about a reload. So the settings are unknown after `nginx -s reload` until the next start. A second way to see a reload was looked for and not found. | `2903019` | TestInstancesThatChanged |
| 8 | high | A listening sshd under another name was missed as root (`internal/collect/instances.go`) | Fixed. | `2903019` | TestInstancesOfSystemd |
| 9 | high | Scripts that cannot be followed left no doubt (`places.go`) | Fixed. Most of them are followed now (`2020798`), and the rest is an instance that is not understood when its text names the program. Of 41 scripts that did start nginx, one is still missed: the command comes out of `base64 -d` and nothing names the program. | `2020798`, `d654d5d` | TestShellOfScripts, TestStartPlacesThatWereMissed |
| 10 | medium | Cron directories, cron scripts without a first line, waiting timers (`places.go`, `systemd.go`) | Fixed. | `d654d5d` | TestStartPlacesThatWereMissed |
| 11 | medium | Supervisors with a file of their own, and an inetd that was not told (`places.go`) | Fixed. The files are searched for names and still not followed. | `d654d5d` | TestStartPlacesThatWereMissed, TestInetdThatWasNotTold |
| 12 | medium | "Affected" for vendor packages without a word about the vendor (`origin.go`, `internal/rows`) | Fixed. The six CVEs of the official nginx image are `version_unknown` with the version of the fix in Debian. "Affected" that stands has a note. | `37b721f` | TestCounterexamples, TestRowsAboutOtherPackages |
| 13 | medium | A fixed package hid an old process or another build (`internal/eval/applicability.go`) | Fixed for detections that are about a server. Seen on a real nginx whose file was replaced while it ran. Version rows still know packages only (`docs/LIMITS.md` 2). | `13a72fe`, `fcdeca6` | TestFixedPackageAndWhatRuns |
| 14 | medium | An older row of a detection overruled the feed (`internal/scan/rows.go`) | Fixed with `version_unknown` and both versions. The release step refuses such a pair. The 26 detections of today have none. | `13a72fe` | TestDetectionAndRows, test_a_detection_whose_row_is_older_than_the_feed_is_not_released |
| 15 | medium | Documented blind spots still gave "not exposed" (`places.go`, `instances.go`) | Fixed for jobs of `at`, units with linger, D-Bus, `if-up.d`, udev rules in `/etc`, scripts in other languages, the loader `ld-linux`, and builds under another name. **Not done as proposed:** a listening process whose file belongs to no package does not make every answer unknown. On an application server that would be all of them. The engine looks into the file in its place, for nginx, sshd and Apache. | `d654d5d`, `fcdeca6` | TestStartPlacesThatWereMissed |
| 16 | low | A process with numbers of its own was left out on a target that is a container (`instances.go`) | Fixed as proposed. | `2903019` | TestProcessesInsideOfATarget |
| 17 | low | A missing empty line lost a package (`internal/collect/pkg.go`) | Fixed, for the database of apk as well. | `2903019` | TestMalformedPackageDatabases |

## Engine: two items of the research on batch 2

| Item | What was wrong | Now | Commit | Test |
| --- | --- | --- | --- | --- |
| 1, several ranges for one package | The first row decided. MongoDB 8.0.16 was called not affected | Rows for one package and release that do not overlap are ranges. Lint names one that overlaps | `e5d3b2a` | TestSeveralRangesForOnePackage, TestLintRows |
| 2, kernels of another origin | Raspberry Pi OS, plain kernels of Ubuntu, a kernel of Debian 13 on 12, the groups Hyperscale and Kmods were called not affected or affected by rows about another kernel. Proxmox was not mentioned. The 6.12 kernel of Debian 12 had no rows | A table of the series per release. A foreign kernel is one entry in `not_checked`. `linux-signed-6.12-amd64` is `linux-6.12` | `e195e22` | TestKernelsOfAnotherOrigin, TestKernelsOfAnotherOriginInDetections, TestSeries |

The names and versions of these kernels come from the research and from knowledge of the projects. No Raspberry Pi and no Proxmox was looked at. The text of `uname -v` on Proxmox is from memory.

## Engine: what the fixes cost

Measured with the feeds of the attack:

- Official images of Debian 12 and 13, Ubuntu 22.04, 24.04 and 26.04, Alpine 3.22 and 3.25, UBI 8, 9 and 10, `node`, `postgres` and `redis`: no answer changed. `nginx:latest`: six CVEs from affected to unknown.
- The newest 20 builds of 148 packages of Debian on a host of Debian 13: 4,159 pairs of build and CVE went from not affected to unknown, in 403 of 2,945 builds. The tracker calls them fixed, if the build was on Debian's line. Most are from experimental, and 20 pairs concern backports.
- Ubuntu's own builds on 22.04 and 24.04: no wrong "not affected" before and after, five answers more unknown per release, all for one entry of the feed whose version is a date.
- A detection about nginx, sshd, Apache or Tomcat now asks what runs on hosts with a fixed package too. That takes about half a second on the machine itself. Through `docker exec` it is 250 commands, 37 seconds on a machine that was busy with other work.

## Engine: found while the fixes were checked

- The lab run showed that nginx 1.24.0 of Alpine 3.19 became unknown without version rows, for a flaw that every release has fixed in 1.22.1. `2213c73` believes a fixed version that two releases share, for a build that nothing speaks against.
- The first version of the rule for packages that an older release left behind (finding 4) took a version of testing that Debian 12 had built for itself (`2.4.68-1~deb12u1`) for one of Debian 12. The sweep over real builds showed it (`8ce07aa`).
- The word "named" in a Python script is no name server (`75fce7e`).
- 145 single changes to `internal/origin/lineage.go` and 32 to `internal/eval/running.go` were tried. The tests did not notice 31 and 7 of them. Tests were added for the ones that change an answer (`3b314f9`, `2213c73`, `4a854ea`), and the rest was not tried again.
- After the fixes: all Go tests, the race detector for the changed packages, all pipeline tests, the lint of the content, and the lab with 466 checks of detections and 677 of rows and settings. One fixture of the lab failed because the disk was full and passed alone. With the race detector TestMatchesRunTimeCost took 16 of its 10 seconds on a busy machine and passed without it.

## Engine: expectations that changed

- `internal/rows/host_test.go`, TestVersionsDecide: a build of OpenSSL 3.1 on Debian 12 is unknown for fixes of 3.0.14 (finding 2).
- `internal/rows/answer_test.go`: a backport of a series that nobody has seen leaves a finding open (finding 2).
- `internal/collect/instances_test.go`, TestInstancesThatChanged: a new worker of nginx no longer proves a reload (finding 7).
- `internal/scan/rows_test.go`: a detection that says "fixed" where the feed says "no fix" gives `version_unknown`. Before, the detection won (finding 14).
- `internal/eval/origin_test.go`, TestBackportsInSingleDetections: a second row for the same source, which was never reached, is a second range (item 1).
- `internal/collect/shell_test.go`: the recordings do not tell a command without arguments from one with an empty argument. The comparison takes both for the same.

## Engine: what is left

- **A program whose name only a command knows.** `$(echo ... | base64 -d)` in a start script leaves no trace, unless the program runs.
- **`ExecStop=`, `ExecStopPost=` and `ExecReload=`** are not looked at. A unit that starts a server when it is stopped is not found.
- **An update without a restart for version rows** (finding 13).
- **Packages of RHEL with a plain `el9`** that were kept from an older minor release (finding 4).
- **Kernels of the realtime stream of Ubuntu Pro** count as affected by everything (item 6 of the research, not part of this work).
- **No real machine was scanned.** Everything ran in containers and on facts made by hand.

# Review of the new ways in: Windows, programs beside packages, devices

Two model agents attacked commit `986c9f1d` on 26 December 2026. One asked whether the answers are true: it wrote down what the makers say about 1,212 pairs of a version and an attacked flaw, and compared. The other one tried to make the scanner lie, leak, lock an account or run out of memory. They reported 32 findings: 3 critical, 14 high, 11 medium, 4 low. A third model agent reproduced all of them, made the repairs and their tests and wrote this record. No person has checked any of it.

None of the 32 was refuted. In one the cause was another one than reported (14), and one is repaired in part only (15).

**What was real and what was not.** Real programs in containers: OpenSSH 9.2 on Debian 12 as the way in, WordPress files of three versions, Tomcat 9.0.80 and 9.0.100, Java 17 with H2 and Log4j 2.14.1, PowerShell 7.4 on Linux. Everything else was asked on answers that were written after the documents of the makers: all firewalls, gateways, switches, hypervisors and storage systems, all Windows machines and all programs on them, and most programs on Linux. **No real appliance, no real Windows machine and no Windows PowerShell 5.1 has run any of this.**

"Fails before" was checked by running the new tests on the code of `986c9f1d`. 36 tests of the pipeline fail there, and five of Go (`internal/makers`, `internal/vercmp`). The new tests of `internal/collect`, `internal/scan`, `internal/device`, `internal/report` and `cmd/provaset` name limits and members that the old code does not have, so they do not even build on it. Their old behaviour was seen in the reproduction with the old program.

## Ways in: the pairs of the first attacker, asked again

207 flaws, 643 of the pairs about flaws that ransomware uses, 639 with a version that no row names.

| Answer of the scanner | Before | After |
| --- | --- | --- |
| affected, and the maker says so | 642 | 696 |
| not named, and the maker calls it repaired or not affected | 369 | 424 |
| unknown, and the maker says nothing | 14 | 14 |
| unknown, and the maker calls it repaired or not affected | 105 | 64 |
| unknown, and the maker calls it affected | 44 | 13 |
| affected, and the maker calls it repaired | 15 | 1 |
| **not affected or silent, and the maker calls it affected** | **23** | **0** |

The repairs were made with these pairs in view, so the second column is no measure for other flaws. As a check beside it, the statements about 26 attacked flaws of devices that are in no pair were drawn by lot and held against the sentence of their record. No contradiction was found. For the twelve of Cisco the sentence names no version, so there only the number of listed releases could be looked at. The one pair that is left is Struts 2.3.4.1, where two pages of the same maker differ (`docs/LIMITS.md` 7.4b).

The count of `python -m provaforge.attacked` did not move. Of the 1,867 flaws on the list of CISA from 23 December 2026 it finds 1,058, before and after, and 246 of the 366 that ransomware uses. With `--prove` and `--play` the scanner was given a machine with each of them and reported all 1,058. The count asks whether a machine with the flaw gets a line, and most wrong answers here were about one version of a flaw that had a line. A flaw also counts when one of the programs that hold it has a row. The new command `python -m provaforge.advisories silent` lists the others that a notice names.

## Ways in: are the answers true

| # | Severity | Finding | Decision | Commit | Test |
| --- | --- | --- | --- | --- | --- |
| 1 | critical | The first repair of VMware, which was not the whole one, counted as the repair: ESXi CVE-2020-3992, vCenter CVE-2024-38812 | Fixed. The corrected versions are typed from the advisory and the release notes and take the place of the record. About 90 advisories that still open were searched for the same sentence, and it stands in no other one about ESXi or vCenter. About 100 older ones are gone from their address | `06b018e2` | test_what_the_makers_corrected_and_the_records_did_not |
| 2 | critical | A branch that a record names without an end was read as one version: MongoDB 4.2, 4.0 and 3.6 (CVE-2025-14847), Junos 22.3 (CVE-2024-39526) | Fixed for the systems and the programs where the short form is the name of a branch | `06b018e2`, `df88344f` | test_a_branch_that_is_named_without_a_version, test_the_forms_that_the_attack_found |
| 3 | high | ThinkPHP 5 was called not affected by CVE-2019-9082 | Fixed. The bounds were read in the source of 5.0.22, 5.0.23, 5.1.30 and 5.1.31 | `06b018e2` | test_libraries_that_the_first_table_had_wrong |
| 4 | high | Spark 3.1.3 was called not affected by CVE-2022-33891 | Fixed, after the page of Spark | `06b018e2` | the same |
| 5 | high | Junos 21.2R3-S6 was called not affected by CVE-2023-36844 | Fixed for every record of Juniper: fields, sentence and solution are held against each other. They differ in 28 of some 6,000 branches | `06b018e2` | test_the_fields_of_juniper_against_its_words |
| 6 | high | A running Java application with a wildcard class path was not looked at, and nothing said so | Fixed. Seen on a real Java 17 with H2 and Log4j. A Java process that leads nowhere is an unknown now | `3224f627` | TestClassPathOfARunningProcess |
| 7 | high | The text report never showed a finding that is only possible | Fixed. It has a group of its own | `55670157` | TestPossibleFindingsAreInTheTable |
| 8 | high | "UPDATE TO" named several versions, the lowest first, and cut off the one that is needed | Fixed. One version, or both where they cannot be compared. The version behind the last affected one is no repair any more, and a FIPS build is none for an ordinary NetScaler | `55670157`, `df88344f` | TestTheVersionBehindTheLastAffectedOneIsNoRepair, TestAnotherLineOfBuildsIsNoUpdate |
| 9 | high | A SharePoint that never got an update had no flaw | Fixed for all three. The first version of every other product of Microsoft was looked at too. The volume editions Office 2019, LTSC 2021 and LTSC 2024 had the same hole, which the attacker had not seen: an Office 2019 from before August 2020 had no flaw. Fixed too. Exchange and SQL Server were right | `06b018e2`, `20072335` | test_a_new_installation_belongs_to_a_branch, test_an_office_that_got_no_update_since_its_installation |
| 10 | high | vCenter with Log4Shell and SMA 100 with CVE-2024-38475 were silent | Fixed, and five more flaws of this kind in systems of Cisco are "unknown" now | `06b018e2`, `64e6677c` | test_what_the_makers_corrected_and_the_records_did_not, test_an_attacked_flaw_that_only_a_notice_names |
| 11 | high | Files were replaced without a restart: the old Tomcat ran and was called repaired | Fixed. Seen with a real Tomcat: the old one is found in the directory that it was moved to. Where nobody can see that, the answer is unknown. What is left stands in `docs/LIMITS.md` 7.4b | `3224f627` | TestNewFilesAndAnOldProcess |
| 12 | high | Versions that the maker calls vulnerable were unknown: NetScaler 12.1 and 13.0, ESXi 7.0, Ivanti, ASA, FTD | Fixed for 31 of 44 pairs. The tables of Cisco are read whole, the solution of Palo Alto's records names branches without repairs, 65 lines are typed. A table that does not say which of two flaws it is about is not used any more: two flaws of ISE had been called good by it | `06b018e2`, `3f455971` | test_a_row_about_every_older_train, test_the_branches_of_panos_that_only_the_solution_names, test_two_tables_that_do_not_say_which_flaw_they_are_about |
| 13 | medium | "No source says anything about this version" was untrue in many cases | Fixed. The sentences speak about the data of Provaset. Fortinet's pages, the solutions of its records and the records beside the lists of Apache and Atlassian are read | `64e6677c`, `df88344f`, `06b018e2` | test_the_page_of_fortinet_has_a_line_for_each_branch, test_the_solution_of_fortinet_names_the_repair, test_the_records_of_the_same_makers |
| 14 | medium | BIG-IP with the repair of CVE-2023-46747, and PAN-OS with the hotfix for CVE-2024-0012, were called affected | Fixed. For BIG-IP the release notes of F5 are read, which end 68 open ranges. For PAN-OS the blank in the version was not the cause: nobody had asked for the record, because its notice has another number. 15 such records are fetched now | `06b018e2` | test_the_release_notes_of_big_ip, test_the_record_of_a_notice_with_a_number_of_its_own |
| 15 | medium | Repaired or never flawed versions were called affected: GLPI 9.5.9, dotCMS 21.06.7, vCenter 8.0 U2e, Webmin 1.850, Splunk 10.0.0 and 9.4.0 | Fixed, but Struts 2.3.0 to 2.3.4 | `06b018e2` | test_libraries_that_the_first_table_had_wrong |
| 16 | medium | 98 percent of the findings about devices had no priority | Fixed. The archive that the test content was made from had no scores. With the whole CVE List 1,287 of 33,898 findings have none (4 percent), and none of the 2,423 about attacked flaws. A flaw that is scored by CVSS 4 only keeps the word for its severity | `64e6677c`, `55670157` | test_titles_from_the_cve_list |
| 17 | medium | Exchange 2019 CU4 and CU6 without the update of March 2021 were unknown | Fixed. That update holds four repairs only, by the words of Microsoft, and an old Exchange with it had been called repaired of others. That is unknown now | `06b018e2`, `df88344f` | test_the_update_of_march_2021_for_old_exchange_holds_four_repairs, TestOneBuildInsideOfABranch |
| 18 | medium | Spring Cloud Gateway before 3.0 was not found, because its jar had another name | Fixed, and Strapi before 4 has the same repair | `511363fa` | TestLibraries |
| 19 | low | An unused copy of Tomcat is "exposed", and the report did not say that it does not run | Fixed with a note. The verdict stays: whoever starts it has the flaw | `3224f627` | TestAProgramThatNobodyRuns |

The first finding about BIG-IP and the one about PAN-OS were two in the list of the attacker and are one line here.

## Ways in: can the scanner be made to lie, leak or stop

| # | Severity | Finding | Decision | Commit | Test |
| --- | --- | --- | --- | --- | --- |
| 1 | critical | On a web server with 40 WordPress sites the scanner looked at 19, said nothing, and called flaws "not affected" as soon as those were updated | Fixed. 40 of 40 are found, before and after the update. Every limit of the search is an unknown that holds back "not affected" | `3224f627` | TestManyWebSites, TestLimitsOfTheWebAreSaid, TestWhatNobodyLookedAtHoldsBack |
| 2 | high | One sleeping process of an ordinary account hid programs of others | Fixed. The places of packages and of the system come first, then the processes from the oldest on. A flood makes an answer unknown and hides nothing | `3224f627` | TestProcessesOfAnAccountHideNothing |
| 3 | high | A recorded Windows file of 30 KB needed 8.2 GB of memory and gave a report of 925 MB | Fixed: 604 MB and 32 MB. Four such files at once stay inside the limits of the compose file (2,560 MB) and end with a report | `3224f627` | TestManyVersionsOfAProgram |
| 4 | high | 1,490 small files and eight processes of an ordinary Linux account cost 2.3 GB | Fixed: 273 MB, and a report of 4.4 MB in place of 195 | `3224f627` | TestAProgramInManyPlaces |
| 5 | high | One name in the program list of an ordinary Windows user stopped the reader for ever | Fixed. The pattern has one way through a text, and each one has a second. The reader ends after 1.2 s with that name. 190 long names that nearly fit are tried against every pattern | `79bfd3cc` | `scripts/windows/tests/run.ps1` |
| 6 | medium | The time limit of a target did not end the work: 392 seconds for empty files | Fixed: 7.6 seconds for 85,000 empty jars, and 2.1 with a limit of 4 | `3224f627` | TestLimitsOfLibrariesAreSaid, TestTheTimeEndsWhileThePartsAreCompared |
| 7 | medium | After a timeout the command stayed on the server when the scanner logs in as root | Fixed with `timeout` on the target, which BusyBox has too. No process stayed behind, six did before. After three slow commands nothing more is asked | `648c3c76`, `a19ca77b` | `internal/collect/timelimit_test.go` |
| 8 | medium | The service forgot a refused login when it started again | Fixed. Five starts and ten rounds: one login, before five | `62fec6b9` | the tests of `cmd/provaset` |
| 9 | medium | A device that says "half done" got 63 signed logins in one scan | Fixed: one signature for a connection | `648c3c76` | TestOneSignature |
| 10 | low | A device could write the password it was given into the report and the log | Fixed. In nine outputs of hostile devices the planted secrets do not stand | `62fec6b9` | the tests of `internal/device` |
| 11 | low | A password that somebody writes in place of a file name was printed | Fixed | `62fec6b9` | the same |
| 12 | low | The Windows reader read files without a size limit, and no guide said what a security product will see | Fixed. 1 MB for a text file, 8 MB for the settings of the web server, a priority below normal, nothing new after 15 minutes. The guides have a section for administrators. The scripts are not signed yet | `79bfd3cc` | `scripts/windows/tests/run.ps1` |

## Ways in: found while the repairs were checked

- A range that is called good and goes on with "affected" behind it was read as good only (CVE-2024-3393 of PAN-OS on the site of its maker, and three flaws of Junos).
- Every answer about every bound of every file was compared before and after each change of the data. That showed mistakes of the repairs themselves, before they were kept: one table of Fortinet counted for two flaws of different products, a whole update of Exchange was taken for the reduced one, and the end of a branch was named as a version to update to.
- Tomcat 8.5: Apache's page ends with the last release of that line, and the records of 74 later flaws name it. They were unknown and are affected now.
- The CVE record of CVE-2023-36845, which is attacked, has "23,2" for the branch 23.2 of Junos.
- FortiOS 6.0.18 came out for CVE-2024-21762 and was called affected, because the record says "6.0 all versions". Its release notes say otherwise.
- The tests about lists compared a fixed day with the clock of the machine and failed from the afternoon of 26 December 2026 on.
- PowerShell: the list of commands and methods that the recorder may use has four new names (`GetCurrentProcess`, `Read`, `IsMatch`, `FromSeconds`). The list asks for a person who looks at every new name. Nobody has yet.

## Ways in: expectations that changed

- `pipeline/tests/test_advisories.py`: a release of Cisco between a listed one and the first fixed one of its train is affected, and a train with "Migrate to a fixed release" as a whole. Both were unknown.
- `internal/scan`: an entry of a Windows machine that could not be read holds back "not affected" for all programs of that machine.
- The answers of the reference in `internal/makers/testdata` were made again.

## Ways in: what is left

- **13 pairs that the maker calls affected are unknown**: two flaws each of FortiOS, of Ivanti and of SMA 100 before 10.2, FTD 6.5, two versions of Ivanti EPMM, Tomcat 6, Exchange 2013. Their pages do not open for a program, or name a condition that a version does not show.
- **What stands in no record and on no page that opens for a program is not known.** The next correction of a maker who does not change his record will be missed in the same way.
- **54 flaws are typed by hand** and nobody has compared them.
- **One process reads all targets**, so an attack that nobody has found yet and that ends it costs the reports of the whole round.
- **No real appliance and no real Windows machine.** `docs/WINDOWS_TESTING.md` has the tests for a person.
