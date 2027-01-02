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

## Engine: the distribution's own builds called unknown

The stricter rule of findings 1 to 5 had a price that the images of the day did not show. Every version that a release has published was tried on a host of that release on 26 December 2026 (`docs/LIMITS.md` 7.1 has the numbers).

| What was wrong | Now | Test |
| --- | --- | --- |
| `liblzma5` 5.4.1-0.2, a part of Debian 12 until May 2025, was `version_unknown` for CVE-2022-1271, with the advice to ask who built it. Debian's tracker names the versions of today. When an update has brought a new version of the software, nothing shows that the first one was Debian's own | The bundles name the version that a release came out with. The rule is the same: a revision that Debian 12 never had stays unknown | TestFirstVersionsOfARelease, TestCounterexamples, TestBuildsOfTheRelease, test_bundle_published.py |
| `netplan.io` 1.1.2-2~ubuntu24.04.1 and other updates of Ubuntu that no security record names were taken for packages of somebody else | The bundles name them | the same |
| A package of Debian 12 as it came out, kept on Debian 13, was judged by the rows of 13. With all packages of Debian 12 in June 2023, June 2024 and August 2025, 65 flaws were wrongly `not_affected` and 1,628 not mentioned | Its own release decides. 4 and 303 are left | TestCounterexamples |
| The tracker says that two flaws in mariadb of Debian 13 are fixed in `11.8.6-0+deb13u1`. Every version of it has the epoch `1:`, so every flawed build sorted above the fix and was `not_affected` | The reader writes the epoch that all versions of the release have, for an update that names the release, and says so in the change report | test_an_epoch_that_the_tracker_forgot |
| Module builds with `el9.2.0.z` and builds for a product that the rows are about (`el9fdp`) were packages of nobody | They are of the release | TestBuildsOfTheRelease |
| RHEL 8 and 10: every report said that the feed has no rows for the kernel `kernel-core` | The binary package needs no line of its own | TestKernelsOfAnotherOrigin |
| A deb that names another builder counted as the release's own when its version was one of the release | The name goes first | TestCounterexamples, TestFirstVersionsOfARelease |

8,850 versions that Debian unstable had of 200 packages, tried on Debian 12 and 13 before and after, show that the longer lists let nothing through: no answer changed to a wrong `not_affected`. 109 went from `version_unknown` to the right one, 3 from a wrong `not_affected` to `affected`, and 4 builds of mariadb that have the fix became `affected` for two CVEs each, because Debian 13 names a later version for it.

## Engine: the attack on that repair

Another model agent attacked the repair above on 26 December 2026. It had not made it. It tried every version that Debian 11, 12 and 13 and Ubuntu 20.04 to 26.04 have published on hosts of the other releases of the family, 35,079 builds of Red Hat on ten minor releases, today's archives of unstable, testing, backports and five other vendors, 66,634 builds of the 306 packages whose lists had become longer, some of them made up, and the package databases of 31 official images, most of them from the months after a release came out. Each answer was compared with that of the rows of the release that has published the build.

**The table is right but for one version.** Of the packages in 17 images of Debian from June and July 2023 and August 2025, 289 of 342 versions are the ones in the table, and the other 53 are later updates or builds of nginx.org and PostgreSQL. The answers that the table turned from "unknown" or "affected" to "not affected" on the release itself were looked up in changelogs, the tracker and sources, 62 for Debian and 54 for Ubuntu. One is wrong, gupnp below.

**What was wrong:**

| Finding | Now | Test |
| --- | --- | --- |
| **Fixes for subscribers of Ubuntu Pro counted for everybody.** redis 5:6.0.16-1ubuntu1.2 was `not_affected` by CVE-2024-46981, because its number is above 5:6.0.16-1ubuntu1+esm2. It came out later, for everybody, and does not have the fix. On Ubuntu 22.04 with all updates and without a subscription this was so for 129 flaws in 20 packages (redis, tomcat9, xrdp, imagemagick, docker.io, python2.7 and others), on 24.04 for 32 in 11. For 158 of the 161 the changelog of the build does not name the fix. The fault is older than the repair, and the look at the new entries of the table led to it | Such a fix holds for builds for subscribers only. A build of the same software for everybody is affected, and a later version of the software is `version_unknown` | TestFixesForSubscribers, TestCounterexamples |
| **An update that lost a fix.** gupnp 1.2.4-0ubuntu1 for Ubuntu 20.04 was made before the security update 1.2.3-0ubuntu0.20.04.2 and came out after it, without the patch for CVE-2021-33516. The source shows it. No record names the version, so it was `version_unknown`, and the table made it `not_affected`. The bundles that are shipped have no rows for 20.04 | The tool takes a version only when its changelog shows every fix that came before it, or somebody has looked and says what shows it. Of 223 versions it refuses this one | test_an_update_that_lost_a_fix_is_not_taken |
| A machine that was upgraded from Debian 12 to 13 runs the old kernel until it is started again, and the rows of 13 decided about it. CVE-2022-45888 and three others were `not_affected` on kernels that have them, because unstable never had these flaws. Some 8,000 flaws per kernel were called affected by the numbers of another series. The first kernel of Debian 12 was in `not_checked` since its version was in the list | The release that keeps the series of the kernel decides, newer or older. "Never affected" of the development line says nothing about a kernel that a release keeps. The answers for all 66 kernels of Debian 12 on 13 are those of Debian 12 | TestCounterexamples, TestBuildsOfTheRelease, TestKernelsOfAnotherOrigin, TestRestartAfterAnUpgrade, TestSeries |
| With its version in the list, the first build of a release passed for an update of any fix with a lower number. The tracker has fixes under a wrong number: `9.0.0-3+deb12u1` for vitrage, which was 9.0.0-3.1 and flawed until 9.0.0-3.1+deb12u1. The forgotten epoch of mariadb is of this kind. No package with a longer list had such a row on that day | The first version is no update of a fix that names the release | TestCounterexamples |
| bubblewrap 0.11.0-2, with which Debian 13 came out, was `not_affected` by CVE-2026-41163 on Debian 12, which has a later version by now. The list of 13 named the build, and nobody asked it | A version that a newer release has had, and the one of the host has not, is judged by the newer one | TestCounterexamples |
| python3.11 3.11.2-6, kept from Debian 12 on 13, was not mentioned, with 65 flaws. The list showed the version by its update 3.11.2-6+deb12u6 only. The same for 14 other packages with 124 flaws | An update in the list shows the version before it | TestBuildsFromElsewhere |

All versions of Debian 12 on a host that says it is 13, before both repairs and after: wrongly `not_affected` 328 and 2, not mentioned 1,039 and 3, wrongly affected 1,775,794 and 51, not checked 4,080 and 0. The two are CVE-2023-28339 in opendoas and CVE-2019-14232 in python-django, where the rows of the two releases contradict each other. All versions of Debian 13 on 12: wrongly `not_affected` 4 and 3, and in these three (mariadb-connector-java, rtklib) both releases have the same build and say different things about it.

**What was not found.** No build of a distribution became `not_affected` that its own release calls affected, for Red Hat's product and module builds, backports and builds of other vendors neither. With the bundles from before the table the new engine gives no wrong answer that the old one did not give, and the old engine reads the new bundles.

**How it was checked.** All Go tests, all pipeline tests, those of the scripts, the schemas, the packaging and the lint of the detections. The new rules were broken in 24 ways. The tests noticed 19 at first, and tests were added for three. The last two change no answer, because another rule gives the same. The real scanner read two file systems with signed content of these bundles: a Debian 13 with a kernel and python3.11 of Debian 12, and an Ubuntu 22.04 with redis, tomcat9 and containerd for everybody. No real machine was scanned, and no person has reviewed the changes.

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

# Review of the console: security, and whether its answers are true

Two model agents examined the console on 26 December 2026. One attacked it at commit `3070b17`, with every role, over HTTPS and from a hostile machine. The other compared what the pages and reports say with real machines, the Debian tracker and a clock that could be moved. 16 findings: 1 critical, 3 high, 5 medium, 7 low.

All 16 were reproduced before the fix and none was refuted. All are fixed, one of them in part (T14). A model agent made the fixes and wrote the tests. No person has reviewed them.

"Fails before" was checked by running the new tests against the program files from before the fix. They failed for every finding but T3 and T4, whose tests call functions that did not exist. For T3 an older scanner was run against a container without `openssh-server`: it listed nothing while `SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u2` answered on port 22. For T4 the package list of Ubuntu 24.04 has no newer version of `linux-image-6.8.0-31-generic`.

| # | Severity | Finding | Decision | Commit | Test |
| --- | --- | --- | --- | --- | --- |
| T1 | critical | A web server that hides its version was shown as clean (`internal/scan/web.go`) | Fixed. A detection that read no version has decided nothing: it is among the failed ones, the target is incomplete, and the machine is "Not decided" on every page and in the reports. A report counts the detections that ran on the machine. | `948838a` | TestWebServerWithoutAVersion, TestWebServerThatHidesItsVersion |
| T2 | high | "All 8 machines were checked", 65 days after the last scan (`store/machines.go`) | Fixed with one rule for all pages, filters, the chart and the reports: a good scan of the last 8 days. A schedule with a longer rhythm does not move the limit, because then the chart and the reports would disagree again. | `0361deb` | TestScansThatAreTooOld, TestTrouble, TestTroubleInTheStore |
| T3 | high | Findings closed as "Gone" while the old sshd still answered (`internal/eval/running.go`) | Fixed for detections about a server: the finding stays open with "Stop it", also when the account is not told which file the process runs. Findings of the version data still close with their package, and the page names the program. | `b17453c` | TestProcessWithoutItsPackage, `lab/console_e2e` |
| T4 | high | The command for a kernel of Ubuntu updated nothing (`core/fix.go`) | Fixed. The command names the installed package that brings new kernels, or the one to install. Real apt with the package lists of Debian 12 and 13 and Ubuntu 22.04 and 24.04 would install it in all 12 cases tried. | `dd01d81` | TestNamesOfRealPackages, TestToUpgrade, TestUpdateOfAKernel |
| S1 | medium | 21 failed logins with invented names kept every admin out at the same address (`auth/login.go`) | Fixed in another way than proposed. To check the password first and slow down afterwards would let everybody guess at full speed. The counters of the address and the account do not hold where the user has signed in before, and a browser in which he has signed in has a counter of its own. Guessing is as slow as before. | `97007b1` | TestNobodyLocksAnAdminOutAtHisOwnAddress, TestMarksOfABrowser, TestNobodyHoldsASignInUp |
| T5 | medium | A package list that could not be read was blamed on the content (`core/versiondata.go`) | Fixed. "Could not be read" is a state of the machine and a kind of finding of its own. | `948838a`, `b17453c` | TestPackagesThatCannotBeRead, TestWhyNoUpdateEndsIt |
| T6 | medium | "Install linux" where only the restart was missing (`web/pages_finding.go`) | Fixed. The scanner says whether an installed kernel has the fix. | `dd01d81` | TestNoteOfAWaitingKernel, TestFixOfAWaitingKernel, TestSignedKernels |
| T7 | medium | "Exposed on 1 of 1 machine", and it was a paused one (`overview.html`) | Fixed. The headline counts the paused machines and names their number. Found on the way: with every machine paused the overview asked for the first machine and showed nothing of the open findings. | `875144f` | TestPausedMachinesAreCounted |
| T8 | medium | `liblzma5 5.4.1-0.2` of Debian 12 was "another build" (`internal/origin`) | Fixed as proposed. The images of Debian 11 to 13, Ubuntu 22.04 and 24.04, Alpine 3.19 to 3.23 and Rocky Linux 9 have no other build that is called foreign. | `232d4dd` | TestFollows |
| S2 | low | A restored backup brought back deleted users and revoked tokens without a trace (`restore-console.sh`) | Fixed. A backup carries its time, and the first start with it writes "Started with a restored backup". The guide and the script say what to take away again. | `d917bf3` | TestARestoredBackupIsInTheAuditLog |
| T9 | low | The day of the oldest file stood next to the name of another source (`web/pages_finding.go`) | Fixed. | `64d53f4` | TestNumbersAndDaysOnThePages |
| T10 | low | "All machines were last scanned today" after a scan with a failure (`web/pages_scans.go`) | Fixed as proposed. | `64d53f4` | TestNumbersAndDaysOnThePages |
| T11 | low | An accepted risk counted as open on the page of the machine (`web/pages_machine.go`) | Fixed, and in the list of machines and on the access page too. | `64d53f4` | TestNumbersAndDaysOnThePages |
| T12 | low | After the end of an exception the chart lagged up to 10 minutes (`engine/keeper.go`) | Fixed. The keeper wakes up at that moment. | `64d53f4` | TestTheChartKnowsWhenAnExceptionEnds |
| T13 | low | `needrestart` is missing on a plain Debian (`web/pages_fixes.go`) | Fixed. | `64d53f4` | TestNumbersAndDaysOnThePages |
| T14 | low | A package of the older release was called flawed on a half-upgraded machine (`internal/rows/origin.go`) | Fixed where the older release has published this very version and names the flaw. Ubuntu's feed does not say which releases never had a flaw, so there the finding stays, and its page says that the flaw can be younger than the package. | `3406c4e`, `dde6902` | TestHalfUpgradedMachine, TestBuildsFromElsewhere |

## Console: what changed besides

- **The database has two more states of a machine** (`0001_initial.sql`), which is allowed until the first release. A console that was installed before this work refuses to start with its old database: the digest of the migration is another one. Such a test installation has to be set up anew.
- **`detections_failed` of a report** also has the detections whose probe read no version. `detections_evaluated` no longer counts them.
- **A second cookie**, `__Host-browser`, lives for 180 days. It opens nothing (`docs/CONSOLE.md` section 5).
- **The scan asks for the processes** of a program whose package is not there. That uses the list of processes that a scan over SSH reads anyway.
- **Words that changed:** "All machines were last scanned" is "The last scan of all machines ran", and "since before its update" is "since before its update or removal".

## Console: found while the fixes were checked

- **A form that waits for the password again never went on.** After 10 minutes a protected step asks for the password. The proof was then younger than the request that carried it, by the time that the hash takes, and was refused as one from the future: the page asked again, for ever. The sample services of the other tests have a clock that stands still, so only the run in a browser saw it, when it was slow enough. Fixed in `web/pages_gate.go`, test TestAFormGoesOnAfterTheProof.
- **The run in a browser looked for "26 December"** in the next runs of a schedule. It works out the days now. Its step about host keys took for granted that ten minutes had not passed since the sign-in, and gives the password again when the console asks for it.

## Console: what is left

- **A new browser at an address under attack.** While somebody fails with the name of an admin at his own address, the first login in a browser that does not know him waits like the attacker, up to a minute each time.
- **Web servers with several probes.** With content that asks a server for several programs, one unanswered question keeps the address from being clean. The content of today has one such detection.
- **`hidepid`.** Where `/proc` is hidden from the account, nobody sees that a removed server goes on, and the finding closes.
- **Kernels of smaller flavours** (`linux-ibm`, `linux-gke`, `linux-nvidia`) get a sentence and no command when no package brings new ones. `dnf upgrade` of a kernel was not run.
- **xz-utils 5.4.1-0.2 on a machine that calls itself Debian 13** was still listed for CVE-2024-3094, because no list of versions had it. Version rows made since then name it for Debian 12, and that release never had the flaw. With older rows it stays listed.
- **The first page of the detections after new content.** The first request makes the list of all entries, 74,503 with the version data of today: 2.5 seconds on a machine under heavy load, more when the content is still being read. In two runs in a browser on such a machine the page that asked first, once the detections and once the search, was stopped after its 10 seconds and answered 503. The next request had the list. This was so before the fixes and was not changed.
- **Not looked at:** the findings that the reviewers called clean were not checked again.

# Version 1 put together

Three lines of work were joined on 26 December 2026: the console after its review, the versions that a release came out with, and the count of containers. A model agent joined them and checked the result. No person has reviewed it.

**What the join itself brought to light:**

| Finding | Now | Test |
| --- | --- | --- |
| The scan asks for processes in rounds until nothing is left to ask, and the count of containers was tied to a single last question | The containers are counted after the last round. That costs 6 commands more than before, 101 in place of 95 on a Debian with an SSH server in a container beside it | TestContainersAreARemark, the lab |
| The lab had not run since the scan counts containers. In Red Hat's image of RHEL 8.6 is neither `ps` nor `find`, so nobody can say whether containers run there. The lab expected that nothing is open, and the reason named no command | The expectation says what is true, and the reason names both commands | TestNoCommandListsTheProcesses, fixture `rhel-minor` |
| The API described the filter `versions` without `unread` and `undecided` | Both are there | TestOpenAPI |
| The test of containers compared the second in which the facts were read, and failed when two scans fell into different ones | It does not look at the time | TestContainersAreARemark |

**The version rows** were made with the pipeline of this version from the feeds of that day: 2,592,909 rows about 75,639 CVEs, in 40 files of releases and minor releases. With the titles and the list of exploited flaws that is 69 files, 9.9 MB packed and 52 MB unpacked. Making them took 374 seconds of processor time and 1.2 GB of memory with one job. A scan needs 1 second of processor time and at most 250 MB with them, and 0.15 seconds and 48 MB without. The time on the clock says little: the machine had a load of 30 to 80 on 4 processors.

**Own builds and doubt.** All versions that Debian 12 and 13 (76,987) and Ubuntu 22.04 and 24.04 (96,642) have published were tried on a host of their release, and all packages of four releases of Alpine and of RHEL 8 to 10 on 19 days. `version_unknown` because of the origin is left where this file and `docs/LIMITS.md` 7.1 say so and nowhere else: `containerd-app` on Ubuntu 22.04, `tomcat9` and `valkey` on 24.04, and six backports of `tor` on Debian 12.

**The lab:** all 21 fixtures of the first part and all 11 of the second, with every detection, in Docker, as file systems, over SSH and over HTTP: 1,354 checks. Two failed, both on `rhel-minor` as told above, and pass now.

**The console** with these rows: the run in a real browser (302 checks on 121 pages, without a problem), and the run from the outside with real machines. In the browser two machines had containers beside them, and on one of these the package of the running SSH server was removed. The scan, the overview, the list and the pages of both said so.

**Against the console before the join** (`a6a1e47`, with rows from its own pipeline): the official images of Debian 12 and 13, Ubuntu 22.04 and 24.04, Alpine and Rocky Linux 9 as file systems and as running containers, and those of the days on which these releases of Debian and Ubuntu came out.

- No finding of an image of today changed.
- `bsdutils` of util-linux 2.41-5, with which Debian 13 came out, was `version_unknown` for CVE-2024-28085 and is `not_affected`. The fix came with 2.39.3-11, and the rows name the version now.
- A target that runs has `containers` in its report.
- `cves_without_row` is lower by 5 on Ubuntu, because the rows that were compared had those of Ubuntu 20.04 too, and by 1 on Debian 13, because the feed is a day younger.

**What is left:** the version that is judged here ran in containers only. The number of containers was compared with containers that share the processes of another one, and not with a real host of this version.

# The attack on version 1

On 26 December 2026 three model agents attacked version 1 as it stood after the join (`399f4f1`), each on one part and on real systems: containers, the kernels and packages that an upgrade leaves on a machine, and the two archives of Ubuntu. They reported 39 findings. A fourth agent reproduced every one before it changed anything. All 39 were real. No person has reviewed this part.

What an answer costs decided the order: "not affected" that is wrong, then "not known" on machines that are normal, then a sentence that the program cannot know.

## Attack: kernels, and what an upgrade leaves behind

| Finding | Now | Test |
| --- | --- | --- |
| **`linux-6.12` of Debian 12 looked clean.** Debian names that kernel only for the CVEs of advisories, and 777 open flaws of the newest build were counted as "without a row" and not listed | The rows of `linux` of Debian 13, of which it is a new build, answer for the rest: 777 affected, 1 undetermined, 23,714 not affected, as on Debian 13 | TestSecondKernelOfDebian |
| **Kernels of Alpine were silently clean.** Alpine names nine flaws, the newest from 2023 | Always in `not_checked`, and no row says "not affected" about them | TestKernelOfAlpine |
| **RHEL: a package kept from an older minor release was not affected,** because the fix of the newer release has a lower number (libxslt, 53 of 249 pairs tried) | The row of the minor release that the build is from decides. When there is none, `version_unknown`. 0 of 249 wrong | TestBuildsOfAnOlderMinorRelease |
| **rpm: the running kernel got the vendor of the lowest installed one.** A kernel of CentOS beside one of Red Hat was judged as Red Hat's: 237 fixes that it does not have were called present | `kernel.installed` has every kernel with its vendor | TestKernelPackageOnRPM, TestWhatARestartEnds |
| **"A kernel with the fix is installed and waits for a restart" was wrong** when the kernel that starts next is another one, or lacks the fix: 6,227 of 6,986 and 6,235 of 6,645 such notes on two upgraded machines | The scan is done a second time with the kernel that starts next, and only what is gone then gets the sentence. 0 wrong | TestWhatARestartEnds |
| **Programs of a release without data were not mentioned** (python2.7 and php7.4 of Debian 11, packages of Ubuntu 18.04) | `not_checked`, by the mark of the version or by a list of 1,618 programs that went | TestProgramsOfAReleaseWithoutData |
| Ubuntu 22.04 with the HWE kernel, upgraded to 24.04: nothing was said about the running kernel until the restart | Judged by the rows of 22.04: 1,710 findings | TestWhatARestartEnds |
| A kernel of the older release got the flaws of the kernel of the new one: 3,509, 3,490 and 2,353 too many | A kernel is judged by the rows of its own release alone | TestWhatARestartEnds |
| A single detection with rows for both releases said "no row covers debian 13" | The release that the build is from decides there too | TestUpgradedMachinesInSingleDetections |
| Alpine: a package that the new release does not have was not judged, and "never affected" of the new release was believed for a build that its own release calls flawed | The last release that has it decides. Of 141 silent pairs on a machine that moved from 3.22 to 3.23, 5 are left, and all are counted | TestWhatAlpineLeavesBehind |
| On Red Hat no note ever said that the waiting kernel has the fix | It does | TestWhatARestartEnds |
| A kernel of Debian 11 was "not checked" and had thousands of findings at the same time: 157,998 wrong pairs over all its versions | One entry in `not_checked`, no finding | TestWhatARestartEnds |
| Kernels of Ubuntu's releases between two that are kept for long, and of 26.04, were missing in the table of series | They are there | TestSeries, TestEveryReleaseWithRowsHasASeries, TestWhatARestartEnds |
| A live patch: the kernel stayed `exposed` without a word, and an old patch made a fixed kernel look flawed | `version_unknown` with the reason, and nothing for a patch of another kernel. A loaded patch is named | TestLivePatchesOfRedHat |
| A backport kernel of Debian 12 that still runs on 13 got flaws that its version has fixed | It is read as the version that it was made of | TestWhatARestartEnds |
| Debug symbols counted as a kernel, and an unsigned kernel did not | The other way round. 7,086 findings gone | TestNames, TestNamesOfRealPackages |
| RHEL 8 to 9: the old kernel was judged in full, and the report said that it could not be compared | The entry is gone | TestWhatARestartEnds |

## Attack: the two archives of Ubuntu

| Finding | Now | Test |
| --- | --- | --- |
| **The console said "Older than the fix" about a build with a higher number,** and named neither Ubuntu Pro nor the reason | "Without the fix. The fix is only in Ubuntu Pro", what the number says, and the ways out | TestChainOfAFixForSubscribers, TestFixNeedsSubscription |
| **18 flaws were `version_unknown` where everybody has a later version of the software.** The limits said that nobody can say. Ubuntu's VEX documents do | All 18 are decided. The rows have both versions | test_a_later_version_for_everybody |
| The console told the owner of such a machine to install "the package of this release", which is what is installed | "Not in the data yet", and that there is nothing to install | TestWhyNoUpdateEndsIt |
| The table said UPDATE TO a version below the installed one | "newest build of Ubuntu Pro", with one line that explains it. `installed_is_higher` in the report | TestFixesBelowTheInstalledVersion |
| The rule took FIPS builds, a PPA and a company's own builds for builds of the public archive | They are foreign builds: `version_unknown` with the reason. 68 answers on the PPA of the attack | TestTheTwoArchivesOfUbuntu |
| A subscriber on 20.04 was told that no fixes are published any more | "for everybody", and on a machine with builds of Ubuntu Pro the question whether it is still attached | TestPlatformFinding |
| `python3-pip` on every Ubuntu 22.04 and `xrdp` on 24.04 were called affected by three flaws that they do not have | Corrected in a list, each after a look at the source or the changelog | test_what_the_tracker_says_counts_while_the_record_names_subscribers_only |
| Two builds for subscribers only were taken for public ones: one has its mark in another form, one has none | The first form is known. The second is a limit | TestTheTwoArchivesOfUbuntu |
| A subscriber's build with the fix was called affected when everybody got the fix later | Rows with both versions, 80 pairs on three releases. Single detections still say it, which is a limit | TestTheTwoArchivesOfUbuntu, test_the_version_of_subscribers |
| FIPS builds of openssl, openssh, gnutls, strongswan and libgcrypt are unknown for nearly every flaw (171 on 22.04, 62 on 24.04) | A limit. The words say now that Ubuntu has records about them and that this data does not | the lists in TestTheTwoArchivesOfUbuntu |
| Snaps were not read, and nothing said so | Named in `incomplete`, and their packages are in `not_checked` | TestSnapsAreNotRead, TestSnaps |

## Attack: containers

| Finding | Now | Test |
| --- | --- | --- |
| **"0 containers" where the group has no name of an engine:** Podman of a system unit with `User=` or after `sudo -iu`, `ctr`, `systemd-nspawn --keep-unit` | The program that watches the first process says it. Any other process with numbers of its own is a reason in `unknown` | TestContainersOfEachEngine |
| **On a host with both versions of control groups,** containers inside of a container were not seen | Each line of the group file is read | TestContainersOfEachEngine |
| "Their software was not checked" was also said about a container that the same report has as a target | "This scan did not look into them" | TestContainersAreARemark |
| The table of the coverage report and the export of the machines left the containers out | Columns for them and for what the version data leaves open. A test compares every row with the columns | TestSummedReports, TestExportsOfLists |
| The technical report said nothing about containers as soon as one finding was open | At the top, at the machine, and in "What this report cannot tell" | TestTechnicalReportNamesContainers |
| The scan of a Docker host through its mounted disk did not mention them | `unknown` with the place where they are stored | TestContainersOfATargetThatDoesNotRun |
| After a failed scan the page of the machine dropped them, and the list and the overview counted them | The page says what the last good scan said | TestPagesSayContainers |
| A step of `podman build` was not counted, against the specification | Counted | TestContainersOfEachEngine |
| Docker without root was "engine not known" | Docker, where it runs as the service of its user | TestContainersOfEachEngine |
| The API did not tell a machine without containers from one that nobody asked | A count of 0, and no value | TestContainersOnAMachine, TestContainersAreNoVersionData |

## Attack: found while the repairs were checked

- **A repair made a new mistake.** The rule for programs of an older release asked whether any distribution has a flaw of the package. With the rows of all distributions, about 520 packages of Debian's own, `ca-certificates` among them, were "not checked". The measurement with Debian's rows alone had shown 0. Now only the data of Debian counts, and only when it was read in full.
- **`ctr` inside of a target that is a container itself** was not seen on a real machine, because the group of the target counted as an answer for every process in it.
- **RHEL after an update to the next minor release:** until the restart the kernel of the last one runs, and it was judged by the rows of the new one. Of 397 such kernels each was called affected by about 200 flaws that it has fixed, and about 60 that it has were not listed. It is judged by the rows of its own minor release now, and all 397 get the answers that they get there (TestKernelOfAnOlderMinorRelease).
- Ubuntu 22.04 has `mime-support` and no record about it. After an upgrade to 24.04 it was "not checked". It is not mentioned now, as on 22.04.

## Attack: measured again

- **The version rows** were made again from the same feeds and 18 small VEX documents: 2,592,921 rows about 75,639 CVEs in 69 files, 9.9 MB packed and 52 MB unpacked. The three files of Ubuntu that name a version for subscribers have the format 1.2, which needs engine 0.4.0. Engine 0.3.0 refuses the content with that sentence.
- **Doubt about own builds.** Every version that Debian 12 and 13 (76,987) and Ubuntu 22.04, 24.04 and 26.04 (139,571) have published, and all packages of Alpine and RHEL on 19 days, on a host of their release: `version_unknown` because of the origin is left for six backports of `tor` on Debian 12 and for one package of RHEL 9.5 on 9.6. The 34 of Ubuntu before are gone.
- **Not checked on a machine of today:** nothing on Debian. On Ubuntu the packages that only bring a snap (`firefox`, `chromium-browser`, `thunderbird`) and three to six kernels for special devices that Ubuntu's records do not name. On Alpine the kernel.
- **The archive for everybody against Ubuntu's own tracker:** 12,486 packages of three releases. None is wrongly not affected. Two flaws are perhaps wrongly affected (`scipy` on 22.04, `mina2` on 24.04). Before, 3 more were, and 18 were unknown.
- **The official images** of Debian 12 and 13, Ubuntu 22.04, 24.04 and 26.04, Alpine 3.22 and 3.23 and Rocky Linux 9, and two older ones of Debian: no finding changed but the words about the end of support.
- **Kernels of RHEL:** 847 pairs of a kernel and a later release of the host. Every one gets the same answers as on a machine of its own release. Before, 16 were called fixed for a flaw that they have, and 9 were not checked for a false reason.
- **Real containers** on a machine with systemd and one with both versions of control groups: Podman of a system unit and with `--cgroups=disabled`, `systemd-nspawn --keep-unit`, Docker with and without root, one with `--pid host`, `ctr`, and a build. The version before counted 0, or 1 when Docker without root ran. This one counts each, and on the second machine it names the build as a reason why there can be more.
- **The lab:** all 21 fixtures of the first part and all 11 of the second, 1,402 checks, all passed. Two kinds of rows of its small excerpt of Debian were completed for it, because the tracker names every package of a release.
- **The console with these rows:** the run in a real browser (302 checks on 120 pages, without a problem) and the run from the outside with real machines (25 steps).
- **Cost:** a scan of a disk with 545 packages needs 1.1 seconds of processor time and 280 MB, as before. A machine of RHEL with a second kernel needs 40 ms more.

## Attack: what is left

`docs/LIMITS.md` 7.1 and 7.2 have the limits: FIPS and realtime builds of Ubuntu Pro, single detections and a subscriber's earlier fix, builds for subscribers without a mark, what Debian 11 left behind in packages that both releases have, live patches, and what starts next when somebody changed the boot menu.

# The second attack on version 1

Two model agents attacked the repaired version (`e80faab7`) on 26 December 2026. One looked for wrong answers about kernels, kept packages and containers with the full version data. The other used the whole program: scanner, content, console, the support file, and a clock that it could move. They reported 22 findings: 6 high, 7 medium, 9 low. Another agent reproduced each before it changed anything. All 22 were real. 20 are repaired and two in part: the secrets with ordinary names, and the new sign-in on a full disk. No person has reviewed this part.

## Second attack: kernels, kept packages, containers

| Finding | Now | Test |
| --- | --- | --- |
| **RHEL 9 with the realtime kernel: 1,677 flaws of the running kernel were "not affected".** From 9.4 on that kernel is built from the source `kernel` and before from `kernel-rt`. An old package that is still installed gave its source to the running one. 1,494 more were not listed and 773 were wrongly affected | Each installed kernel has its own source. In four pairs of releases every answer is that of the reference: 10,436, 10,212 and 9,150 affected | TestKernelPackageOnRPM, TestRealtimeKernelsOfTwoSources, TestUpgradedMachinesInSingleDetections |
| **Ubuntu: 25 of 113 programs that 22.04 does not have, and 22 of 225 on 24.04, were kept and not mentioned,** with 1,415 known flaws | The list of such programs is made from the archives too, and says up to which version a program belongs to an older release. Silent: 0 and 0 | TestProgramsOfAReleaseWithoutData, test_bundle_corrections.py |
| **Alpine: "never affected" of the newer release was believed for a kept build** when the release of the build is silent. Its silence means nothing | The first version of a package in each release is known. A build from before gets `version_unknown`, or "affected" when an older release has the fix in a later version. All 35 pairs are answered | TestWhatAlpineLeavesBehind |
| **RHEL: flaws that only the rows of the build's own minor release name were not listed** for a kept package: 4,174 pairs of 7,724 builds | Those rows are asked about every flaw. 0 left | TestFlawsThatOnlyTheOlderMinorReleaseNames |
| **Podman without root: each container counted twice,** because its network program `pasta` was taken for one | Counted once, on a machine with systemd and Podman 5.4 | TestContainersOfEachEngine |
| Kernels from Debian's backports: the restart that ends most findings was not named, and the console advised an update that is installed | The sentence stands at 3,436 of 3,436 and 1,867 of 1,867 findings. Before, 118 and 49 | TestWhatARestartEnds |
| A browser with the setuid sandbox made it "not known whether containers run here" | Known, also with a helper program and in a group that has the name of an engine | TestContainersOfEachEngine |
| A live patch for a kernel of an older minor release was ignored after the update to the next one | Read for the kernel that runs: 0 of 174 pairs without effect | TestLivePatchesOfRedHat |
| Two reasons in `not_checked` were not true: a program that was "older than" a release that never had it, and a package that was taken for a snap | "does not have, or not any more", with the last release that has the program. A package only brings a snap when its version says so | TestProgramsOfAReleaseWithoutData, TestSnapsAreNotRead |

## Second attack: the whole program

| Finding | Now | Test |
| --- | --- | --- |
| **After a clock that ran ahead the schedules stopped for weeks,** and every page said "All machines were checked" | The schedules and the plans of reports get a new time as soon as the clock is back. A scan with a time that is still to come does not count, and every page says that the clock is wrong | TestAClockThatRanAhead, TestADoubtfulClock, TestPlansAfterAClockThatRanAhead |
| **One start with a clock far ahead deleted the audit log and all scan reports** | Nothing goes for its age before the clock has run evenly for three days. In the same run nothing was deleted. A clock that stays wrong for longer is a limit | TestKeeper, TestOldReportsGoUnlessKept, TestOldMessagesAreDeleted |
| **A file of version data that failed once stayed old until a restart** | The next pull reads it again, also when the list did not change | TestAFileThatFailedOnce |
| **The support file had secrets from settings of nginx and sshd,** 25 of 32 marks that were placed | It has no values of settings any more: `provaset facts --without-values`. 0 marks | TestLeaveOutValues, test_secrets_stay_out |
| The page about the content did not say that a file was refused, and the overview named a wrong reason | "Files with a problem", with the reason for each, and a link from the overview | TestAFileThatFailedOnce, TestProblemsOfFeeds |
| Machines got the sentence about the end of support of another system, because the title of the first one stood for all | A title that holds for every system. The system and the day are at the machine | TestPlatformFinding |
| **Saving from a page that was opened earlier took back what others had changed,** without a word: a machine was scanned again, a role came back | A form knows what it showed. What its reader left alone keeps the value of today, and what both changed is asked again. That holds for machines, findings, people, schedules and target dates, and for a text that comes back after a new sign-in | TestRebase, TestTwoPeopleOnOnePage, `lab/console_ui/behave.js` |
| With OpenSSH 9.8 or later the scanner's own login made nginx, Apache and Tomcat unknown | The session of the scan is left out under its new name too | TestInstancesWithoutRoot |
| Secrets in known forms reached the pages and the database when a detection compares the value | Masked by more names, forms and places: 62 of 178 marks before, 32 now. What is left are secrets with ordinary names, in paths and in free text, which is a limit | TestRedactNginxArgs, TestSecretsInFilesOfKeysAndInSSH |
| On an upgraded machine the page let the tracker of Debian speak about the wrong release | The release of the row that decided | TestMachineMarks |
| The list of detections counted findings under an exception as open | Every page counts the same way | TestMachineMarks |
| With a full disk programs could not read any more, and the health check said "ok" | Tokens and sessions go on for reading. `/healthz` answers 503 until something can be stored again. A new sign-in needs room, and the guide says so | TestAFullDiskCanBeRead, TestTheHealthCheckOfAFullDisk |
| The API gave a wrong reason for an unknown kind of false alarm | It names the kinds that there are | TestNewExceptionChecks |

## Second attack: open points of earlier reports

- **The page of an update said "is being checked now" for as long as it stayed open.** Only the pages of one machine and of one finding ask for themselves. The others say now that a scan has begun and that they do not follow it (TestAScanFromAPageThatDoesNotFollowIt).
- **"Leave it to the schedule" without a schedule.** The offer stands only when a schedule that is switched on takes the machine. The last page of the wizard also said "takes it from now on" about one that is switched off (TestAddMachineToTheEnd).
- **"No row data" in the terminal** is "no version data" now, as in the console.
- **No catalogue from `scripts/update-content.sh`** is no fault of this version: the script has made one since `9041e3fb`, and says so when it cannot (test_the_catalogue_belongs_to_the_list).

## Second attack: found while the repairs were checked

- **A repair did not work in a program that runs.** The schedules were planned again in every test and not in a run with a clock that moves. Go compares two times of one process by what has passed between them, so the worker did not see that the clock went back. The run found it, and the test looks for it now.
- **RHEL on a host that stays on an older minor release:** 1,102 answers for 164 builds were "not affected" because of a higher number, although the fix was made for a later minor release. The rule for kept packages holds there too now (TestBuildsOfAnOlderMinorRelease).
- **28 files stood under "Files with a problem" for good.** They are for minor releases of RHEL and hold only the rows that differ (TestProblemsOfFeeds).
- **A release without support was explained as a package** that is "older than the fix". It has a chain of its own (TestWhyAVersionIsUnknown).
- `nodejs-current` of Alpine 3.25 was judged by the rows of 3.24, and CVE-2026-123873 was wrongly "not affected". `librelp` of 3.24 was wrongly affected.
- The text that comes back after a new sign-in was put over what others had changed meanwhile.

## Second attack: measured again

- **The version rows** are those of the attack before. Nothing in the pipeline changed, so they were not made again.
- **Realtime kernels of RHEL:** four pairs of an old and a running kernel, all answers as in the reference. A container with two real rpm packages: 10,436 affected by the source `kernel`. The version before said 8,073 by `kernel-rt`.
- **Ubuntu after an upgrade:** of the programs that both releases have, 1 of 2,473 and 1 of 2,361 is silent, both `python-pyftpdlib`, whose flaw is fixed in the build. Before, 104 and 200.
- **Normal machines:** 64,508 to 95,818 packages of five releases of Ubuntu: only the packages that bring a snap are not checked. Eight days of Alpine on their own release: no doubt, and nothing left out. 10,590 fixed builds of RHEL on the minor release that they are from: the last repair changed the 1,102 answers above and no other.
- **RHEL, packages kept from an older minor release:** 17,094 builds, 22,454 pairs of a build and a host. No flaw is missing, and 3 answers are "not affected" where the older release says "affected". Each of the three was looked at and is right.
- **A machine with systemd,** Debian 13: Podman without root and after `sudo -iu`, a service of a user, a browser with its sandbox. Every number is right, and nothing is unknown because of the session of the scan.
- **A clock that moves:** 25 and 500 days ahead and back again, in a console that runs. No scan report and no line of the audit log went. The schedule ran again on the next day.
- **A file that fails once:** version 3 of a content without its file for Debian 12, and then with it. The next pull took it, and the scan after it found the 252 findings.
- **The pages:** 690 views in a real browser at two widths, no problem, and 269 checks of what they do.
- **The lab:** all 21 fixtures of the first part and all 11 of the second, 1,402 checks, all passed. The run in a real browser with real machines, 302 checks on 120 pages without a problem, and the run from the outside, 25 steps.

## Second attack: what is left

`docs/LIMITS.md` 6, 7.1 and 7.5 have the limits: a clock that stays wrong for three days or longer, secrets with ordinary names, builds of Alpine 3.20 and 3.21, `w3m` of Alpine, and a build that was kept from an older minor release of RHEL with the fix of that release, which counts as affected.

# The proof of version 1

An agent that wrote none of the repairs ran everything again on 26 December 2026, from a fresh clone of `81e857e5`, and played `docs/VM_TESTING.md` and the console guide on three machines (`docs/VM_TESTING.md` section 8). No person has reviewed this part.

**Two faults were repaired. Neither is in the program itself.**

- **`make demo` stopped in the middle.** The demo changes one byte of the detection for CVE-2024-6387 and looked for a version that had to stand there once. Since the detection has rows for builds of another release (`1b3af828`), it stands there twice. The demo names the row now. Test: `DemoTampering` in `lab/test_e2e.py`.
- **`prepare-target.sh --user NAME` ended with a line to take it back that lacked the name.** On a machine that has the account `provaset` as well, that line removed this one and said "The scanner can no longer log in here", while NAME could still log in. The line has the name now, and a dry run shows it. Test: `test_the_way_back_names_the_account`.

Both tests fail with the files of before.

**Run again, all passed:** the Go suite, `go vet` and `gofmt`; the tests of the pipeline with Python 3.11, 3.12 and 3.13 (961 each); 29 and 31 tests of the scripts; the schemas (486 checks); the packaging with shellcheck 0.12.0 (2,446 checks); all 32 fixtures of the lab (1,402 checks); the console from the outside with version data (25 steps), once more with the race detector; the console in a real browser in one go (302 checks on 120 pages); 2,070 views of the sample pages and 269 checks of what they do; the scripts of the console on Ubuntu 24.04 and Debian 12; the demo. The two sweeps over packages that a RHEL host kept, which the last rule change had left out: no flaw missing in 7,724 builds, and in 22,454 pairs the same 3 answers "not affected" as before.

**Seen and left as it is,** because it does not stand in the way:

- **The list of closed findings says "Not read" under "Version now"** when a scan before had read the new version already and only a restart closed the finding. The version was read then too. The page of the finding says it right.
- **`prepare-target.sh` and the console both call their account `provaset`.** The script refuses an account that it did not make. The commands of the console replace the key of the script, and `scan-ssh.sh` cannot log in any more. Use `--user` for one of the two.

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

- **13 pairs that the maker calls affected were unknown**, and two of them are left: see "The join with version 1: the 13 pairs one by one" below.
- **What stands in no record and on no page that opens for a program is not known.** The next correction of a maker who does not change his record will be missed in the same way.
- **63 flaws are typed by hand** in 74 lines and no person has compared them. Before the 13 pairs were looked at one by one, it was 54 in 65 lines.
- **One process reads all targets**, so an attack that nobody has found yet and that ends it costs the reports of the whole round.
- **No real appliance and no real Windows machine.** `docs/WINDOWS_TESTING.md` has the tests for a person.

## The join with version 1

On 26 December 2026 the released version 1 (engine 0.4.0) was merged into the branch with the new ways in (engine 0.5.0): 173 commits, 41 files with conflicts that git saw. This list has those that git could not see. Every one was found by reading both sides, or by asking both programs about the same machines.

| Conflict | Now | Commit | Test |
| --- | --- | --- | --- |
| **"1.2" was the name of two formats of a rows file.** Version 1 gave it to files with fixes for subscribers, this branch to files about Windows, devices and programs. A released scanner would have read the wrong one | Files about Windows, devices, programs and libraries are 1.3 | `d5cb7f89` | TestFilesThatAreRefused, `schema/check.py` |
| **An index with bundles for the console said that engine 0.4.0 can read it.** The released 0.4.0 cannot | 0.5.0 | `d5cb7f89` | TestIndexesOfOlderVersions, TestIndexesThatDoNotFitTheirVersion |
| **Two rules of version 1 read a list that is empty here.** This branch keeps lines packed. Programs that went and the second kernel of Debian 12 would have been silent, without an error | They ask the packed list | `d5cb7f89` | TestProgramsOfAReleaseWithoutData, TestSecondKernelOfDebian |
| **Rules for the minor releases of Red Hat met the service packs of SUSE.** Both sides had a method of the same name for it | One rule each. A package of RHEL that was kept keeps its known origin, and SUSE has its own list | `d5cb7f89` | TestBuildsOfAnOlderMinorRelease, the tests about SUSE in `internal/rows` |
| **Kernels of SUSE after an upgrade** were judged by the rows of the new release and called "not checked" at the same time | Judged by the rows of the release that they are from. On invented machines with openSUSE Leap 16 or SLES 16 and a kernel of 15.6 or 15.7 up to 4,456 flaws of the wrong kernel are gone | `d5cb7f89` | TestWhatARestartEnds and the comparison below |
| **Two limits for a target that does not answer.** Version 1 gives up after two questions without an answer, this branch after three slow commands. The limit on the target would also have cut a long package list on a slow line | Both hold, for two things: a lost machine and a slow command. An answer that can be long has ten minutes | `d5cb7f89` | `internal/collect/timelimit_test.go`, `lost_test.go` |
| **Programs outside of packages on a machine that was cut off.** The new readers took a lost connection for "nothing there", so a flaw could have become "not affected" | They return an error, and the scan fails | `7786b038` | `internal/collect/lost_test.go` |
| **The stop of everything did not reach the new search of addresses**, and that asked port 2222 without being told | It does, and it does not | `d5cb7f89` | `internal/console/discover` |
| **Two migrations with the number 2** | `0010_devices.sql`. The numbers 2 to 9 are given out to other branches, and a database may get them later | `d5cb7f89` | TestMigrationsThatComeLater |
| **Two sentences for one thing**: "row data" and "version data", "no security fixes" and "no security fixes for everybody", "nobody can say" and "this data does not say", and a title with the name of the system in it, which the console groups by | The ones of version 1. The first sentence of the note names the system or the device | `d5cb7f89` | TestPlatformEOL, TestWithoutSupport |
| **The page of the content named 105 files as a problem for ever**: "the feed was not read in full" for each file about a program, a device or Windows, and "fortios all" as a system | One sentence for each source | `342cb5e2` | TestProblemsOfTheFeedsAboutMakers |
| **The page of a finding about a program, a device or Windows ended with an error**, because it read the row of a package. No join did that. It was so on this branch and no test had opened such a page | It names the program and its repair. A version that the data does not have is no "strange build", and a device without support is no "release" | `9d05bb6a` | TestPageOfAFindingAboutAProgram |
| **The command beside a repair of Extended LTS** asks the repository of Debian, which does not have it | A sentence says so | `7bcdef87` | the same |
| **The tool that makes the list of programs that went** stopped as soon as the content had rows of Debian 9 to 11 | It asks only for releases that have an archive | `3ee77f96` | test_a_release_with_rows_that_nobody_upgrades_to_is_no_living_one |
| **"Never affected" and "repaired" of Red Hat about one flaw.** Both programs believed the first for a build from before the repair: a kernel of 8.1 on RHEL 8.6 and CVE-2021-47293. Version 1 as released does so too. Found by looking up in the rows why an answer had become "not affected" | `version_unknown` with both statements. 157 pairs of package, flaw and minor release are like that, six of them about the kernel | `22edf482` | TestNeverAffectedAndRepairedInAMinorRelease |
| The register of sources did not know the address of Ubuntu's records, so the pipeline refused to read them | It does | `d5cb7f89` | `pipeline/tests/test_register.py` |

### The join with version 1: the 13 pairs one by one

| Pair | Before | Now | Because |
| --- | --- | --- | --- |
| FortiOS 5.6.8, CVE-2020-12812 | unknown | affected | The sentence of the record: "6.0.9 and below" |
| FortiOS 5.6.9 and 6.0.8, CVE-2019-5591 (two pairs) | unknown | affected | The sentence of the record: "6.2.0 and below". The repair is a setting, so versions after it stay unknown |
| Ivanti Connect Secure 22.5R1, CVE-2024-21887 | unknown | affected | The sentence of the record: "9.x, 22.x" |
| Ivanti Connect Secure 9.0R3.4, CVE-2021-22893 | unknown | affected | "PCS 9.0R3 or above". The NVD lists 9.0R3.3 and 9.0R3.5 and has a gap |
| Firepower Threat Defense 6.5.0.2, CVE-2020-3452 | unknown | affected | The cell of Cisco's table names two ways, and the reader of the tables left it alone |
| SMA 100 10.2.0.2-20sv and 10.2.0.3-24sv, CVE-2021-20016 (two pairs) | unknown | affected | The NVD: 10.0.0.0 to below 10.2.0.5-29sv |
| Ivanti EPMM 11.12.0.4 and 12.4.0.1, CVE-2025-4427 (two pairs) | unknown | affected | "12.5.0.0 and prior", with the repaired version of each branch from the NVD |
| Tomcat 6.0.40, CVE-2016-8735 | unknown | affected | Tomcat 6 has a page of its own at Apache. It is read now, with 72 statements about flaws of that line |
| SMA 100 9.0.0.10-28sv, CVE-2021-20038 | unknown | unknown | The notice names 10.2 and does not clearly speak of 9.x |
| Exchange 2013 15.0.1497.4, CVE-2020-0688 | unknown | unknown | Microsoft's list of builds has none of February 2020, and the page of the update does not open |

The old sentence about them was wrong: it spoke of two flaws each of FortiOS and of SMA 100 before 10.2. Of the 1,212 pairs, 707 are rightly affected now and 2 unknown where the maker says "affected". No other answer changed.

### The join with version 1: what was measured

All of it was asked of containers that were started for it, of invented machines and of recorded files. No real appliance, no real Windows and no real upgraded machine was asked.

**The count of attacked flaws.** `python -m provaforge.attacked --prove --play`, with the list of CISA from 23 December 2026: 1,058 of 1,867 before, and the same 1,058 after the merge, 246 of them used by ransomware. With the data for the 13 pairs it is 1,059 and 247. The one that is new is CVE-2021-20016 of SMA 100. None is lost, and the scanner reported each of them on a machine that has it.

**Invented machines.** 276 machines, one to four of every release with rows, with 808,106 packages in versions that any release of the distribution names. Such a machine is much worse than any real one. The answers that changed:

| Before | After | Pairs | Because |
| --- | --- | --- | --- |
| no answer | not affected | 170,683 | Kernels of another release of SUSE and Red Hat were not checked. They are compared with the rows of their own release now |
| affected | no answer | 25,704 | The flaw is one of the kernel of the host's release and not of the older one that runs (openSUSE Leap 16, SLES 16). Kernels of AlmaLinux 8 and Rocky Linux 8 on 9 and 10 are named as not checked |
| affected | not affected | 20,601 | The same kernels: their own release repaired the flaw in a build with a lower number. Live patches for a kernel that is not there. Packages of Debian that are from a release without the flaw |
| unknown | affected | 4,865 | Builds of Debian 10, 12 and 13 on Debian 9 to 11 are judged by the rows of the release that they are from |
| not affected | affected | 3,106 | Older kernels of Red Hat, and packages that Alpine leaves behind |
| not affected | unknown | 2,525 | The same, where the older release says nothing. 71 of them are from the repair about Red Hat above |
| no answer | affected or unknown | 2,995 | Programs that the release does not have, on Debian and Alpine |
| unknown | not affected | 1,520 | The rows of the release that the build is from, and Fast Datapath of Red Hat |
| not affected, affected or unknown | no answer | 523 | Packages of Ubuntu that only bring a snap, and live patches for another kernel |
| | named as not checked | 6,786 more, 294 fewer | Programs that are in no data for the release |

**The same asked the other way round.** A second program, in Python, read the rows of the release that each kernel is from and compared the versions itself: 1,945 kernels of Red Hat, AlmaLinux, Rocky Linux, SUSE and openSUSE on the same machines, and 3,688,160 pairs that these rows call affected. The scanner calls 3,605,664 of them affected and 4 unknown. 82,384 it does not mention, and 108 (11 flaws) it calls not affected. All of these are kernels of SLES 12 SP5 on SLES 15 or 16 (`docs/LIMITS.md` 7.5). For every other kernel nothing is wrong.

**Images of Linux.** 55 images of Debian, Ubuntu, Alpine, Rocky Linux and of the test lab, each started and scanned with both programs, each with its own content. Three verdicts differ, and all three come from version 1:

- CVE-2024-6387 on two images of the lab where sshd starts from a unit with another name: "not exposed" before, "exposed" and "exposure unknown" now. The older detection knew four names of units and did not look at this one.
- CVE-2024-2408 on an image with openssl of RHEL 8.6: "not affected" before, unknown now, because the fix is a build for 8.9 with a lower number.

Beside that only words differ, and two images without `ps` and `find` say now that nobody knows whether containers run there.

**Recorded files of Windows.** Ten recorded machines: no verdict, no version and no file differs. The title of the finding about a release without support does.

**The pairs of the first attacker.** 1,216 answers after the merge: none differs, not even in a sentence. After the data for the 13 pairs, eleven differ, the ones above.


# Version 1 joined into version 2

On 26 December 2026 the branch of version 1 with its last repairs (`81e857e5`, engine 0.4.0) was merged into the new pages, which are engine 0.5.0. `docs/CONSOLE_NEXT.md` lists where each change that a user of version 1 sees stands now.

## Joined: tried with the real programs

- **The upgrade.** The program of version 1 was built from its commit and worked through `lab/console_e2e` with five real machines: 1,044 findings, 27 scans, 9 reports, an exception. Then people's things were added in its pages: a brand, a template, a saved filter, other due dates, a schedule. This version opened the database, brought it from schema 1 to 5, and every table had as many rows as before. 260 pages opened without an error, and a scan of the same machines closed and opened nothing.
- **Back again.** Version 1 refuses the upgraded database: "It has schema 2 (work) and Provaset 0.4.0 knows up to 1. Start the newer version, or restore a backup from before the upgrade". A database that a build of this branch had made with the older 0001 is refused as one of a different build.
- **Content.** The content that version 1 was released with, 2,592,921 version rows for engine 0.4.0, loads here. Content with links and lists about attacks was refused by the real 0.4.0, as a program and as a console: "the index needs engine 0.5.0, this is 0.4.0". Its old content stayed in use.
- **This version** went through `lab/console_e2e` with the content for 0.5.0.

## Joined: found on the way

| Found | Repair | Test |
| --- | --- | --- |
| **"Take it" on the start page emptied the person, the date and the ticket of a task.** The button sent a word that the page did not know, and an unknown word was taken as "save the form" | The button sends the right word, and an unknown one is refused | TestTwoPeopleOnOneTask |
| **The band about a wrong clock was gone as soon as somebody signed in.** It looked at the last line of the audit log, and a sign-in writes one | The console remembers a clock that ran ahead for the three days in which nothing is deleted, and a machine whose last scan is still to come shows it until its next scan | TestADoubtfulClock, and a real console with times from the future |
| **Reports said nothing about a wrong clock** | Every type says it on its first page, in every format | TestEveryReportSaysThatTheClockIsWrong |
| **A message and a log that writes everything down could wait for a day that a wrong clock had chosen** | A message goes at once, and the log has its usual detail again | TestDestinations, TestLogWatches |
| **An export of the audit log left out what a clock had written that ran ahead** | It is in an export without an end | TestAudit |
| **A support bundle had the values of all settings** | It names the settings and leaves the values out, as the file for support does since 0.4.0 | TestFilesAndBundle, TestLeaveOutValues |
| **A machine with containers had the mark "Nothing open" on the page of a scan** | "Nothing open, checked in part", as on the board | TestPagesSayContainers |
| **Content for a newer version was called a fault of the network or of the signature** | The page says that the console has to be updated | TestContentForANewerVersion, TestPull |
| **`make content-release-dev` stopped** at our own claims about attacks | It takes the files along that they are made from | |

## Joined: what is left

- The API carries no digests. Who changes the same object through the API and in a page: the last one wins there.
- A template, a planned report, the builder and the end of an exception ask as a whole. The question does not say which part has changed.
- A machine that was scanned while the clock ran ahead counts as not checked until its next scan. That is meant.
- The run of the image in a browser with 18 machines (`lab/console_browser`) was not made again after this merge.

# The attack on the release of version data

A model agent attacked the way from the public lists to the scanner on 26 December 2026, on the day it was built (`8464b1f7`). It worked with the real lists of two days, 2.6 million rows, with invented names and test keys, and with a plain git repository in the place of GitHub. It reported 19 findings: 2 critical, 6 high, 8 medium, 3 low. Another agent reproduced each before it changed anything. All 19 were real, and all are repaired as far as a program can do it. What is left of them stands at the end. No person has reviewed this part.

What held: no way was found to get a changed file, a file of another batch or a mix of two batches signed.

## Version data: the first page

| Finding | Now | Test |
| --- | --- | --- |
| **A false fix in a version that the package already had was "the ordinary change".** 7,876 open flaws of Debian 12 were called fixed in the version in the archive. The page said "Nothing", the batch was approved, signed and delivered, and a machine went from 318 findings to 0. The same for 2,019 flaws "fixed in 0" and for 4,738 fixes for subscribers | A new fix that is not above everything that the package had is a kind of change of its own, with a limit of 20 rows for a release. All three batches stop | test_fixes_in_a_version_that_the_package_had_close_the_gate, test_the_first_fix_of_a_package_is_compared_with_what_the_release_has_published, test_first_fixes_are_listed_and_close_the_gate |
| **The job that reads the lists could write the whole first page** through a field of its manifest. The honest page lay below it | Each field has a form in which nothing can be told, or is compared with the files and the index in use. A report has one first page, or it is refused | test_the_manifest_brings_no_words_into_the_report, test_a_page_that_got_into_the_report_is_noticed, test_the_job_that_reads_the_lists_does_not_write_the_page |
| **New rows for Red Hat 9.6 silenced the rows of Red Hat 9,** and were "391 rows came" | What a machine was told before is compared with what it is told now. One such row closes the gate: no real list has any | test_a_minor_release_that_takes_back_what_the_major_one_says, test_a_fix_for_a_minor_release_is_compared_with_what_this_release_had |
| **8,000 lowered fixes were below every limit,** and 60 of them were visible as 274 in the place of 214 | Each kind has its own limit and its own number that is usual, and one row of each kind is among the ones to open | test_each_kind_of_change_has_a_limit_of_its_own, test_one_row_of_each_kind_of_change_is_opened |
| 1,191 findings "nobody knows" ended without a word | A kind of its own, with the limit 20 | test_an_answer_that_nobody_had_can_end_a_finding |
| Half a list looked like a whole one in a first batch | The page shows the size of each list beside the expected one, and stops at 10% less | test_a_first_batch_shows_the_size_of_each_list_and_stops_at_half_a_list |
| Packages that lost their list of published versions were not named. The scanner then believes "not affected" for a build from anywhere | Named, with the limit 20. Another form of the file closes the gate | test_lists_of_versions_that_are_gone_are_named |
| A list that was read and refused "could not be read" | "was read and not taken, because something is wrong with the list" | test_a_list_that_was_read_and_not_taken_is_not_called_unread |

## Version data: signing and git

| Finding | Now | Test |
| --- | --- | --- |
| **The approval of the first batch became good again when all version data was taken out.** Older data was signed and delivered | An approval names the release that was in use and holds for the next one only | test_the_approval_of_a_first_batch_does_not_wake_up_again, test_an_approval_does_not_outlive_the_release_that_left_it_out |
| **After a loss of files, or after data was taken out, no new batch could be offered,** and the message sent the person in a circle | A lost or passed approval waits for nothing. The way of the runbook was tried | test_a_batch_whose_files_are_lost_does_not_block_the_next_one, test_after_all_version_data_was_taken_out_the_way_is_open_and_nothing_old_comes_back |
| A run that began before an approval offered over it when the branch was deleted meanwhile | The job takes the branch of now, and the program compares once more before it pushes | test_a_run_that_began_before_an_approval_does_not_offer_over_it |
| **A pull request from a fork got our title and our summary,** and kept the one of the release from being opened | Only pull requests of this repository count. Tried with a stand-in for `gh` | test_the_pull_request_has_the_summary_as_its_text |
| **The job that builds the index could end all updates with one number.** 8 more lies were signed and only the scanner refused them | The signing job checks the form with the schema, takes the next number, known engines and 14 days. Of 49 lies, 0 are signed, and 14 were before | test_the_signer_does_not_take_the_index_at_its_word, test_the_form_of_an_index_is_the_one_of_the_schema |
| An old signed index, given as the pending one, brought back revocations that were taken back | It counts only above the version in use, and the signing job reads it from the branch itself | test_an_old_index_as_the_pending_one_brings_nothing_back |
| A line in which a name stands twice was fine for the report, and the scanner skipped it. A host lost a finding | A new file has to be the bytes that this program writes. The status of a scanner names lines that it skips, and a release stops at the first one | test_a_file_has_to_be_written_the_way_this_program_writes_it, TestSkippedLineIsReported, test_what_the_scanner_does_not_take_is_not_delivered |
| The index could name a digest of which only the start was right, and leave an approved batch out without a word | The whole digest counts. The signing job stops, unless the person who started the run said that the batch stays out | test_the_signer_does_not_leave_an_approved_batch_out |

## Version data: the person

| Finding | Now | Test |
| --- | --- | --- |
| With `core.autocrlf` of git for Windows the approval was impossible | `.gitattributes`, and the report is read from the commit. Tried with this setting, not on Windows | test_the_approval_works_where_git_changes_line_ends |
| An approval that a program had put there said "nothing left to do", with the lines to merge it | The command says who committed it and asks whether it is yours. If not, it says not to merge | test_an_approval_that_somebody_else_put_there_is_no_reason_to_merge |
| Seven steps were missing in the documents | `docs/RUNBOOK.md` sections 1 and 3.6, and the text of the pull request | |
| A name of characters that nobody sees, a day in 2016, "I have read nothing." | Refused | test_an_approval_that_does_not_hold |
| 9 of 14 ways to approve from a workflow passed the check | The word in any form, on listed lines only. All 14 are found. A program that hides the word gets past it | test_check_packaging.py |

## Version data: found while the repairs were checked

- **The address behind a row came from the file.** The job that reads the lists could have sent the person who checks a row to a page of its own, which confirms every lie. The head of each file is now the one of this program (test_the_head_of_a_file_is_the_one_this_program_writes).
- **"In the version of an older fix" is ordinary for kernels of Ubuntu.** The attacker had seen no such row between two days. Four weeks of the lists show up to 60,000 in one day, nearly all in kernels: Ubuntu names the flaws of a kernel days after its release. So kernels have limits and usual numbers of their own. `docs/research/version_data_changes.md` has what was counted.
- **Debian publishes a browser and names its flaws a day later,** 18 in one day and 146 in one week. All flaws of one such program count as one.
- **Ubuntu has no words for "not affected".** It takes the row away, mostly 90 to 400 times in a week for each release. A limit of 20 for rows that are gone, as proposed, would stop every weekly batch.
- **Titles that were kept had no age** on the page.
- **Bringing the same files back after a second look** works: it needs a new report and a new approval.

## Version data: what is left

- **Below a limit a wrong row is only named and counted.** `docs/SECURITY.md` section 2.1 and `docs/LIMITS.md` say how many can go through, that a wrong fix in a version that looks new is not conspicuous, and that nobody can tell a false fix in the newest kernel of Ubuntu from a true one.
- **The 10% stop the newest release of Ubuntu in three of four weeks,** because its list still grows that fast. Whoever approves once a week will accept `rows/ubuntu-26.10` often, and that acceptance covers everything that is over a limit there. Approving every day avoids it.
- **For Red Hat and Alpine nobody has measured what is usual.** One edition of Red Hat's archive was at hand, and its publisher keeps no older ones.
- **Nothing ran on GitHub:** the triggers, the environment, the permissions, artifacts, pull requests and those of a fork. The names of its settings come from its documentation.
- **Who can merge into `content/approvals` can write another name.** Nothing compares the name with the account that merged.
- A lying job can still leave out what is new in a list, call an old list new, or give one line of text as the reason why a list was not taken. The page shows that line in quotation marks.

# The approval against Windows, devices and programs

The approval of version data was built and attacked for the packages of Linux distributions. Files about Windows, devices, programs and libraries came to it by a merge, and nobody but its builder had looked at the seam. A model agent looked at it on 1 January 2027, as the job that reads the lists and lies. Every row of the first table was tried on the code before the repair: the batch passed the gate, and no line of the first page spoke of it.

| What could be taken away | Now | Test |
| --- | --- | --- |
| **"No fix" became "fixed in" a version that every machine has had for years.** It counted as a repair that came out | Both files are asked about the same versions. A repair in a version that is not newer than all that the old file names for its branch is a kind of its own, with a limit | test_a_repair_in_an_old_version_is_no_good_news |
| **The head of a file about Windows:** a hotpatch in the list of full updates, another month of an update, a hotpatch that holds more, another day. No row changes, and the scanner calls other machines repaired | Every change below the newest known update closes the gate | test_the_tables_of_windows |
| **In the rows of Windows** a hotpatch for an old flaw, a package beside it, the word that a setting is needed taken out, an earlier day | Each is a kind that is counted | test_less_about_windows |
| **A new branch of a product takes machines over** from the branch before it and names none of its flaws | Each version is asked about in the whole file | test_a_new_branch_takes_versions_away |
| Another scheme, in which 9.10 is lower than 9.9. Another order of the updates of .NET Framework | Closes the gate | test_another_way_to_compare, test_the_order_of_updates |
| One version in the middle of a range, behind 400 others of the same flaw | No number of versions ends the look | test_a_long_list_hides_no_version_behind_its_length, test_one_version_in_the_middle_of_a_range |
| A patch that is named for an old flaw ends it where somebody sees the patch. "Nobody knows" became "not affected" | Both are counted | test_less_about_a_device, test_nobody_knew_and_now_all_is_well |
| **Half of all rows about Windows in a first batch.** The page said that it shows the size of each list, and these were not in it | One line for each kind beside the expected number, a gate at a quarter less, and the files that are missing by name | test_a_first_batch_names_what_it_lacks |

**The limit was 20 or one hundredth of a file, in rows.** In Chrome's file that were 62, and for Windows one flaw counted up to three times. It is ten flaws now, whatever the size. The real lists of five weeks had at most six in all files together (`docs/research/version_data_changes.md`).

**Sentences that were not true.** The page put "up to 22 in a day are usual" beside the rows of FortiOS, a number that was counted for Debian and Ubuntu. It called a flaw of Windows "one flaw in one package of one release". It wrote "fortios" and "windows-client-11 24h2". A list was "read" when the run that should have read it was stopped: the result of the day before stood there. All four are repaired.

**On GitHub the batch had none of it.** The workflow that asks the makers was another one than the one that makes the batch, and nothing took its work. One does both now. The commands of the workflow were run with stand-ins for the two programs. On GitHub nothing ran.

**What is left.**

- A flaw that is new and comes with a repair that is too old has nothing to be compared with. The same holds for packages.
- A branch of which no version was known: a first repair there is counted as "first fix" and not as a lie.
- The rule for Windows exists in Go and not in Python, so there the parts of a statement are compared and not the answers. A change that ends nothing can be counted. The other way round was looked for and not found.
- What is usual in a week with a Patch Tuesday of Microsoft was not counted.

# Old flaws that nobody can decide

Real Windows machines with the newest programs had up to 17 flaws "version unknown". The first idea was a rule: where a program has one line of versions, a version far above the last affected one has the repair. **It is wrong, and two programs show it.**

- **7-Zip, CVE-2018-10172.** The record says "through 18.01". `FM.cpp` of 26.07, from December 2026, still calls `AddLockMemoryPrivilege`, which gives the account of the user the right to lock memory: the flaw.
- **Wing FTP Server, CVE-2019-25267.** The record names 6.0.7 alone. The maker's own list has the repair under 6.1.9. Nine versions lie between.

**The rule that is right** needs somebody who names the version with the repair, and one line of versions. Then every later version has it. The record names it with "unaffected" or in a sentence of its writer, or a person has typed the words of the maker. Which programs have one line stands in a closed table: 7-Zip, Notepad++, Serv-U, Wing FTP Server and WinRAR.

| Proof | Result |
| --- | --- |
| The whole lists of the five makers, 532 versions with their days | No version came out after a higher one. For Serv-U the list begins with 15.5.2, because the pages before it have no day |
| 108 flaws of these programs, each real version, against what the NVD calls affected | 5,200 pairs, and one is called "not affected": WinRAR 7.00. The NVD took 7.00 beta 4 for it |
| The NVD as the one who names the repair | Not taken. For CVE-2025-47811 it ends the range before 7.4.4, and the record says "through 7.4.4" |

| Unknown for the newest version | Before | Now |
| --- | --- | --- |
| 7-Zip | 5 | 4: CVE-2018-10172 is really open, for CVE-2022-29072 the maker says that it is a flaw of Windows, and for two the record says "some later versions are unaffected" |
| WinRAR | 7 | 1 |
| Edge | 4 | 0. One is a flaw of the service Entra ID and of no version of Edge |
| .NET | 1 | 0. Microsoft names .NET Core 2.1 for it without a usable number, and every other channel was made unknown too |
| Notepad++ | 9 | 1 |
| Serv-U | 50 | 9 |
| Chrome on Windows, on Linux | 18, 59 | 7, 0 |
| All programs of the two tables | 659 | 525 |

Programs with several lines at once stay as they were: Zabbix 5.0.19 is repaired and 5.4.8 is not, and the record of CVE-2022-23133 looks like those of the others.

# An overdue schedule after an update

Tried on 1 January 2027 with a database that version 0.4.0 had made and used: 5 machines, 1,044 findings, 27 scans and a schedule that was due. Its content was made and signed by the programs of version 0.4.0 from real lists: 7 detections and 69 files of version data. Each program ran in a container on a copy of the same directory. The machines themselves were not there, so a scan that starts ends with "None of the machines could be checked".

| Started on that directory | Stored content | What happened |
| --- | --- | --- |
| Version 0.4.0 | none yet | The scan started 6 seconds before the content came, and failed with "There is no detection content yet". A message about a failed scan went out |
| The merged program before the repair | none | The same, 5 seconds before the content came. The run of that night was over |
| The merged program before the repair | there | The scan was queued 9 seconds before the content was loaded, and waited for it |
| Now | there | Content after 16 seconds, the scan 2 seconds later. No message before |
| Now | none | Content after 5 seconds, the scan one second later. No message before |
| Now | none, and the source has none | No scan. One message that the run waits, with the reason. The schedule stays due |

# All version data with one command, on an empty machine

A model agent did on 1 January 2027 what `docs/CONSOLE_GUIDE.md` says, on an empty Debian 13: a container with systemd and a Docker of its own, 3 GB of memory, 2 processors and a proxy that inspects TLS. Other work ran on the same computer, with ten to fifty programs that wanted its four processors, so the times are long.

| Step | Time | Received | Most memory of the whole machine |
| --- | --- | --- | --- |
| `scripts/install.sh` | 4 minutes | 419 MB | not measured |
| `scripts/get-version-data.sh`, part one: 73 files about Linux, 9.6 million rows | 31 minutes | 1.4 GB | 1,668 MB, with the console running |
| Part two with the notices on the disk: 105 files more | 39 minutes | 242 MB | 1,420 MB |
| The same command again two hours later: the makers asked for what is new | 10 minutes | 113 MB | 1,800 MB |

The Linux lists of that last run were not read to their end. Up to a hundred programs waited for the four processors by then, and it was stopped after two hours and a quarter. A second run on 26 December, on the day of the first, took 37 minutes. **How long the next night takes on a quiet machine was not measured.** The console loaded all 214 files and took 430 MB. The disk keeps 1.8 GB.

The lists of 26 December (1.2 GB) and the 5,000 notices of Cisco, Fortinet, Palo Alto Networks, the NVD and Microsoft were put on the disk before, to ask nobody twice. So a list was fetched only when it had changed since. The run that had fetched them all, on 26 December and in the container of the tools alone, took 1 hour and 42 minutes.

| What went wrong there | Now |
| --- | --- |
| Docker did not know the certificate of the proxy | The guide has the three commands |
| A folder could not be written, and the run said that the change report could not be shown | A program that breaks off is told from one that is done |
| After Ctrl-C in part two the next start was refused for a minute, and then began with Linux again | It goes on with part two at once |
| The NVD stayed silent at one of 55 questions, and 24 notices were left for the next day | One more try after 30 seconds |
| Part two said that the titles "could not be read". It reads no list of a distribution | Said only when a list failed |
| The first page for the person who approves had no word about the size of 105 new files | A table with the expected size of each kind |

# Review of Windows over SSH

A model agent attacked commit `88e8a435` on 26 December 2026: as a thief of the key, as an ordinary user of the machine, as a machine that lies, as an administrator with bad luck, and as the owner who reads the page. It reported 14 findings: 4 high, 6 medium, 4 low. A second model agent reproduced them, made the repairs and their tests and wrote the table. A third one checked each of the 14 again on 1 January 2027 and found six neighbours of them, which stand below. No person has checked any of it.

**None was refuted.** Numbers 2 to 7, 11 and 12 were reproduced twice with the attacker's own programs on the script that he attacked, 3, 8, 9 and 13 by running the new tests without the repair, and 10 is plain in the text of the page. Two rest on the pages of Microsoft, because no Windows was at hand: the rights below `C:\` (1) and what the firewall lets in (14).

**What was not proven when this table was written.** Nothing of it had run on a real Windows, neither the script that was attacked nor the repaired one. What has run since stands below, in "The first real machines". The played machine of the tests is nearer to Windows than before: each file has rights of its own and takes over those of its folder, a file has two states while it is swapped, the power can fail and the disk can be full at each change. It is still played.

| # | Severity | Finding | Decision | Commit | Test |
| --- | --- | --- | --- | --- | --- |
| 1 | high | On Windows 11 every account can change the set-up script that an administrator starts again | Fixed. The console, `scan-ssh.sh` and the pages put it into `C:\Program Files\ProvasetSetup`. The script refuses to run where others can change it, its folder, or take a folder above it away, and names the lines that put it right. The lines for `-Check` and `-Undo` compare the hash first. The recorder had the same hole in three pages: what runs as administrator lies in `C:\Program Files\ProvasetTest` now | `d73d4d2a`, `8502eb76` | `target.ps1` refusals, TestTheLinesForAWindowsMachine, test_a_windows_machine, test_the_guide_and_the_scripts_agree |
| 2 | high | A full disk or a power failure can destroy `sshd_config`, and `-Undo` deletes the only copy | Fixed at the one function that writes: a whole new file beside the old one, then the swap, and the old one stays until the server runs. `-Undo` puts the copy back when the settings are damaged, and keeps both when nobody knows what became of them. `-Undo` works on a full disk, or stops and leaves the settings whole | `8502eb76`, `00314a3a` | `target.ps1` power, disk, files, others |
| 3 | high | After an interrupted run an ordinary user can own the facts, and `-Check` is content | Fixed four times over: the folder is made before the download, one that somebody else could have touched is made new, the task always writes a new file, and the program that sends looks who may change the open file. `-Check` and the reader look at each file | `8502eb76` | `target.ps1` others, `run.ps1` part 4, test_a_file_that_lies_there_already_is_not_used, test_the_scanner_says_what_is_wrong |
| 4 | high | An ordinary user can put his own SSH settings in place during the download | Fixed. The folder is made first with the rights that the server gives it itself, and everything in it is looked at again right before the first start | `8502eb76` | `target.ps1` others, refusals |
| 5 | medium | A second run locks out the people who use SSH since then, and `-Undo` removes the server under them | Fixed. Each run, and `-Check`, looks for four signs that somebody has changed the server. A second run then changes nothing for others. `-Undo` leaves an opened server running, and switches a changed one off that nobody else could use. A server that is switched off and has settings or keys of its own is refused with a sentence | `8502eb76` | `target.ps1` others, refusals |
| 6 | medium | The settings are tried with 127.0.0.1, and variables of a thief can reach the program | Fixed. The server is asked for each address behind `-From` and each address and port of the machine, in the set-up and in `-Check`. The block has a list of variables of its own. A later block can still add to it: then `-Check` says so | `8502eb76` | `target.ps1` refusals, trouble, test_no_variable_from_outside_reaches_the_program |
| 7 | medium | Damaged notes leave a machine that can neither be taken back nor set up | Fixed. Notes are written in one step and checked when they are read. Damaged ones, and ones that others could have written, count as none. Without notes `-Undo` takes back what has our name, and switches a server off that was ready for the scanner alone | `8502eb76` | `target.ps1` others (six kinds of damage) |
| 8 | medium | The scan account itself makes six programs unknown | Fixed. The reader knows it by its description. When Windows does not answer that question, the account counts as before | `8502eb76` | `run.ps1` part 4a |
| 9 | medium | A task that fails since yesterday is not told | Fixed. The first line of the answer has the word of the last error, and the report and `-Check` say it. Facts of a server count for nine hours and no longer for 26. A computer that may sleep keeps the 26, with a sentence from nine hours on | `8502eb76` | TestWhatTheMachineSaysAboutItsLastReading, TestADocumentOfAnotherTimeOrMachine, test_a_machine_that_can_no_longer_read_itself_says_so |
| 10 | medium | The page for the owner leaves out steps | Fixed: the two addresses, how the file gets there, the network of a new virtual machine, what the first scan does not show, a restart in the middle, a line with `BAD` | `d73d4d2a` | test_every_script_has_only_its_own_files |
| 11 | low | The SYSTEM task looks for its commands along the module path of the machine | Fixed in the first line of all five scripts | `8502eb76` | `run.ps1` part 8b |
| 12 | low | With an authority for user keys, other keys get the document too | Fixed in the block, and `-Check` looks for both ways | `8502eb76` | test_nobody_else_gets_in, `target.ps1` trouble |
| 13 | low | A stolen key can fill the memory of the machine | Fixed in part. One session for each login, and the file is closed before the answer goes out. Nothing limits the number of logins: `docs/SECURITY.md` 2.10 says so | `8502eb76` | test_one_session_for_each_login |
| 14 | low | The list promises a closed port without a look at the firewall | Fixed. The list and `-Check` say when the firewall is off, when it lets nobody in, and when a policy ignores the rules of the machine. They name other rules that open the port by its number. A rule for a program is not found: `docs/LIMITS.md` | `8502eb76`, and on 1 January | `target.ps1` trouble |

**From the attacker's list of gaps**, repaired as well: a window over SSH is refused, because the script restarts the server under it. A link in the place of a folder is refused and never followed. SYSTEM may have another name in another language. Test W3 has a line for `ssh -R` and one for variables.

## Windows over SSH: found while the repairs were checked

- **Newer Windows may bring the group "OpenSSH Users" with the server,** and settings that let only this group in. The script looked for the group before the download and would have stopped on a new Windows 11. It looks again after the download and after the first start (`00314a3a`).
- The empty folder in the Task Scheduler stayed when the power failed right after the task was removed.
- When the power fails in the middle of the swap, the server starts without its settings and makes new ones. The old ones come back then, and the server starts once more.
- A set-up that the power ended while it wrote its notes for the first time could neither be taken back nor started again.
- The advice of the old script for a folder with wrong rights repaired the folder and left the files in it to their owner. It says now to delete the folder when nobody needs it.
- Files that an administrator makes belong to the administrators, as far as we know. Where they belong to him alone, the script gives them to the group. Before, it would have stopped at its first own file.
- An error that nobody expected names the functions and the lines of the script now ("Where:"), without its folder.

## Windows over SSH: neighbours that the second look found

| Beside | Fault | Now | Test |
| --- | --- | --- | --- |
| 1 | The script can lie in a safe folder below one that every account may take away, for example `C:\Tools\ProvasetSetup`. Then somebody puts his own folder in its place | It looks at each folder above it up to the disk, and refuses | `target.ps1` refusals |
| 1 | Section 0 of `docs/WINDOWS_TESTING.md`, which came with the merge of `platforms`, started the recorder with all rights out of `C:\ProvasetTest` | It starts it in `C:\Program Files\ProvasetTest`, and the recorder itself says so when an administrator starts it where others can change it | test_the_guide_and_the_scripts_agree, `run.ps1` part 2 |
| 2 | **The SSH server of Windows tells Windows that it runs before it reads its settings** (`scm_start_service` in `wmain_sshd.c`). The script looked once, so a server that ended a moment later counted as one that runs, and its old settings did not come back | It has to run for five looks, a second apart | `target.ps1` trouble |
| 4 | No test saw the look right before the first start. It is the one that counts when the installation of Windows itself changes the folder | A test does | `target.ps1` others |
| 5, 14 | `-Check` was content when somebody had opened the server that was for the scanner alone | It says what was changed | `target.ps1` trouble |
| 6 | When the server has two ports, a `Match LocalPort` for the second one was overlooked | Each port is tried | `target.ps1` refusals |

Two tests about the pages for Windows failed on `platforms` since section 0 was written. They are repaired here. A test of the console (TestWalkWithoutContent) failed on every first of January, because it took the date of today for an empty one. The repair comes from the branch `start-after-boot`.

## Windows over SSH: do the tests see it

Each repair was taken out of a copy, one at a time, and the tests were run: 31 changes for all findings but number 10, which is about a page, and for the neighbours. One of them no test had seen, the look right before the first start of the server. It has a test now, and all 31 are seen.

## Windows over SSH: the first real machines

On 1 January 2027 a model agent ran the set-up on real Windows for the first time: on fresh machines of GitHub Actions, which are deleted afterwards. The branch `win-lab` has the lab (`lab/windows-real/`) and the logs stand on GitHub for 90 days: [the whole lab with the scripts as they are](https://github.com/Truvis/AIP-Provaset/actions/runs/53186813214), [the script killed at each change](https://github.com/Truvis/AIP-Provaset/actions/runs/53184316698), [the first try of all](https://github.com/Truvis/AIP-Provaset/actions/runs/53179238109). No person has checked it.

| Machine | What it is | How it differs from a normal one |
| --- | --- | --- |
| Windows Server 2022 Datacenter | build 20348.6019, x64, SSH server not installed | A folder `C:\ProgramData\ssh` with one file of GitHub is there. For a second round it was taken away |
| Windows Server 2025 Datacenter | build 26100.34034, x64, SSH server installed and running | So the script takes it for a server that others use. For a second round the server and its folder were taken away |
| Windows 11 Enterprise 25H2 | build 26200.10251, **ARM64**, SSH server not installed, Defender on with real-time protection | Nearest to the machine of an owner. The processor is another one, and 26H2 is newer |

All three: one administrator who is signed in, hundreds of programs of developers, English, nobody at the screen. The answer `yes` came from the lab and not from a keyboard.

**What failed first, and is repaired**

| Seen on | Fault | Now | Test |
| --- | --- | --- | --- |
| all three | **The set-up stopped each time:** "ga_init, unable to resolve user provaset". Every `sshd_config` of Windows has `Match Group administrators`. To know the groups of an account the SSH server signs it in, and only SYSTEM may do that for somebody else (`get_user_token` in `win32_usertoken_utils.c`). So `sshd -T` answers an administrator about himself and about names that nobody has, and about no other account | A task asks as SYSTEM and is gone a moment later. It also finds out that the account may not sign in over the network, and the script says that in words | `target.ps1`: the played server refuses as the real one does. Without the repair 75 checks fail |
| Server 2022, made like a new machine | **The set-up and `-Check` said that all was right, and the server refused the key.** `icacls /inheritance:r` left everybody the right to read the list of keys, in a folder that our script had made. The server of Windows Server 2022 wants nobody else there. Those of Server 2025 and Windows 11 accept it | The list of rights is set whole, and `-Check` looks at it | `target.ps1` round, trouble |
| all three | **`-Undo` left `C:\Users\provaset`.** The SSH server signs the account in and never out, so Windows holds the folder until a restart | `-Undo` says so, and a second one after the restart takes the folder away. Tried with a folder that Windows had let go | `target.ps1` trouble |
| all three | With `-WhatIf` 30 lines about modules of PowerShell came first | They are gone | the lab |
| Server 2022 and Windows 11 | **Windows goes on with the installation when the script is ended.** `-Undo` found no SSH server and took its notes away. 90 seconds later the server was there, not started, with its rule of the firewall on for everybody, and nobody knew any more where it came from | The notes say when the installation began. `-Undo` waits up to three minutes, keeps the notes when the server has not come, and says to start it once more | `target.ps1` trouble, power |
| all three | Windows noted for the account "Password required: No". It has a password | It notes "Yes" | `target.ps1` trouble |

**What held on all three**

- **The page for the owner, word by word.** The lines of `docs/WINDOWS_SSH.md` were taken out of the page and run. Without the line `Unblock-File` Windows refuses the file, as the page expects.
- **The scan.** The first login takes 14 to 19 seconds, because Windows makes a folder for the account. Each one after it takes half a second.
- **The facts.** Each of the 112 questions got an answer or "not there", on each machine, and none was refused or failed. The build, the list of updates, the last start, the listening ports, 7-Zip, Chrome, Firefox, Edge, ten versions of .NET, Visual Studio and Defender were compared with what other commands of Windows say, and were the same. With the version data of 25 December the two servers, which have every update, show one flaw: CVE-2013-3900, a setting that Windows leaves open. That is right.
- **The thief of the key.** 15 other commands, a terminal, sftp, scp in both ways, three subsystems, forwarding in both directions, a proxy, variables from outside, another key, no key, four other names and another address: nothing but the refusal. With an account that may do everything sftp, scp, a terminal and the forwarding in both directions came through, so these tries can show something.
- **Variables from outside are a real danger on Windows.** Microsoft writes that `AcceptEnv` is not available, and it is: with that line for everybody `COR_PROFILER` arrived in the session of an administrator. In the session of the scan account it did not, because the block has a list of its own.
- **An ordinary user** of the machine could change, delete, read or rename nothing of 11 files and folders, and could not start, stop or change the task or the service.
- **People who use SSH there** got in before, after the set-up and after `-Undo`, as an administrator and as an ordinary user. The settings were the same bytes at the end. **An open session stays open** when the script restarts the server.
- **`-Undo`.** A list of some thousand facts about the machine before and after: accounts, groups, services, rules of the firewall, tasks, rights, files, registry. What differs is the folder above, the registry key `SOFTWARE\OpenSSH`, and what Windows does by itself meanwhile.
- **Killed right before a change,** as when somebody closes the window: 243 times in one run, and `-Undo` brought back the machine from before every time. On Server 2022 each of the 63 changes of the set-up with the installation of the SSH server, and each of the 37 of `-Undo`. On Server 2025 55 changes of the set-up beside a server that others use, 46 of a second set-up, and each of the 29 of `-Undo`. On Windows 11 13 of them, because a round takes five minutes there. A killed program is no power failure: that one was only played. Since `-Undo` knows that Windows may go on with the installation, a kill right before the installation is the one case where it keeps its notes and asks to be started once more. In the run of the whole lab two jobs are red for that reason, and [this run](https://github.com/Truvis/AIP-Provaset/actions/runs/53189609322) starts it twice.
- **The names of the groups in German** ("Administratoren", "Benutzer"): the set-up, the scan and `-Undo` work.
- **The login over the network taken away**, in both ways in which companies do it: the script stops and says it, and `-Undo` takes all back.
- **The scanner with an address of its own.** On Server 2022 the scanner ran in a container, and its packets came through the firewall of the machine. From the address behind `-From` it reads the machine. From another one it gets no answer at all. When somebody opens the port with another rule, `-Check` names that rule, and the key does not work from there.
- **Time.** Windows needed 30 seconds (Server 2022), 3 to 5 minutes (Windows 11) and 9 to 13 minutes (Server 2025) to fetch its SSH server. The rest takes 20 to 30 seconds.

**What this does not prove** stands in `docs/LIMITS.md`.

## Windows over SSH: what is left

- **No machine that a person uses, and no restart.** The list in `docs/LIMITS.md` says which Windows nobody has tried.
- The owner of `sshd_config` is the group of the administrators after a set-up, whoever it was before, and its second owner is the group of the accounts of this machine. Windows uses neither for anything here.
- The list of commands and methods that the scripts may use has new names (`Get-NetFirewallProfile`, `Get-NetFirewallPortFilter`, `Get-NetIPAddress`, `Set-CimInstance`, `GetAccessControl`, `SetAccessControl`, `TrimEnd`, `GetAttributes`, `Move`, `Replace`, `Flush`, `Write`, `Translate`, `Parse`). The list asks for a person who looks at every new name. Nobody has yet.

## In use: what an attacker found

The first version said "not in use" when nothing spoke against it. An attacker asked real containers and two virtual machines and found twelve cases, five of them severe, in which that was wrong. None closed or hid a finding. Each put a flaw behind others that were less urgent. The rule is the other way round now (`docs/SPEC.md` section 5.4): "not running when we looked" needs a proof, and "not known" is what remains. Each test fails without its repair.

| Found | Now | Held by |
| --- | --- | --- |
| WordPress, RabbitMQ, Glances, SpamAssassin and Django answer the network and were "not in use" | A script is found by the name of its process and by its service. Code of a script language rests only when the times of the last access say so, and pages of a web server not while its configuration leads to them | TestScriptsAndTheirPackages, TestServedPages, TestLastAccess, TestPackages |
| "Not in this build of the kernel" for code that is in it | A rule from another tree, and a setting that the configuration does not name when the tree is another minor release, prove nothing | TestJudge |
| With `hidepid` everything was "not in use" and the look "complete" | Process 1 has to be there, every process has to tell its state, and the option of the mount is read | TestIncompleteLooks |
| Parts of the kernel that every account can have loaded counted like a driver without hardware | `can_start`, `loadable`: they count, and the words say who can | TestCanLoad, TestKernelParts |
| telnetd behind inetd, git behind a socket with `Accept=yes`, and the libraries that sshd loads at a login | inetd and the templates of sockets are read. What a program needs that waits for connections is "not known" | TestWhatStartsPrograms, TestStartersProgram, TestPackages |
| PackageKit and realmd (D-Bus) and mtr (capabilities) | `can_start`, `any_account` | TestWhatStartsPrograms |
| curl that cron runs every five minutes | `in_use`, `scheduled` | TestWhatStartsPrograms, TestStartersProgram |
| Code in the kernel itself was "on the disk", because a part there has the same name | When all settings are on in the kernel itself, it is built in | TestJudge |
| Two installations were one entry that named one directory | One entry with every directory | TestTableNamesPlacesAndReasons, TestExampleReportOfMakers |
| An address in the name of a service, and homes outside of `/home` | The instance of a service is left out. Homes come from `/etc/passwd` and from names like `homes`, and below one only the name of the file is shown | TestPrivateNames |
| On Alpine the scanner found its own `timeout` and called the look incomplete | It is left out, and a process that is gone at a second look makes nothing unknown | TestOwnCommandsAreLeftOut |
| "NOT IN USE AT THE MOMENT" above a critical flaw that is open to the network | "NOT RUNNING WHEN WE LOOKED", a column for each state, and a reason for each entry | TestTableNamesPlacesAndReasons |

### In use: what was measured

Two virtual machines with real kernels and real disks (ext4), installed with `debootstrap` and the packages of a usual server, scanned over SSH as root with the engine from before the repair and after it. The clock of the machine was set forward by 45 days between two starts. The counts of each verdict are the same before and after.

| | Things to fix: in use, every account can start, not known, not running | Flaws: the same, and not in this build |
| --- | --- | --- |
| Debian 13, nginx, MariaDB, 364 packages, 45 days old, before | 22, -, 3, 30 | 482, -, 58, 552, 142 |
| after | 21, 2, 15, 17 | 480, 117, 204, 307, 126 |
| the same machine two hours old, after | 21, 2, 23, 9 | 480, 117, 280, 231, 126 |
| Ubuntu 24.04, Apache with PHP, MariaDB, 558 packages, 45 days old, before | 48, -, 8, 46 | 913, -, 127, 1066, 188 |
| after | 46, 9, 26, 21 | 909, 315, 259, 637, 174 |

- On the Debian `git` and a library of Python are "not known" because the tester had used them by hand that day. Without that it was 19 things that did not run.
- **The kernel of the study** (Debian 13, 6.12.90-2, with its 95 loaded parts, judged from the files of the real packages): 7,977 open flaws. Before 2,006 in use, 164 not known, 4,188 not loaded, 1,619 not in this build. After 2,012, 208, 2,567 and 1,580, and 1,610 in parts that every account can have loaded.
- **All 21,901 flaws on four builds** (Debian 12 and 13, Ubuntu 22.04 and 24.04) against the real build rules, run with `make` and the settings of the packages: no answer says less than the truth, where 6 to 22 open flaws of each build did before through equal names alone. For Red Hat 9.2 the functions of the files were looked up in the symbols of the kernel: of 715 "not in this build" none is in it. What was found there were functions of the same name in files of other architectures and of another driver.
- **The 699 answers that the attacker had drawn by lot**, held against their patches again: none is wrong. The one that was (CVE-2026-72080) is "not known".
- **The list of things to fix** was made again from the single findings by a program of its own, for 5 reports with 371 entries: no difference.
- **The times of access** were tried on ext4, XFS and Btrfs on a real kernel: starting a program, loading a library by its name and reading a file each move the time, and a file beside them that nobody touched keeps it.
- **Not tried:** ARM, Red Hat and SUSE on a real machine, NFS, a machine that a virus scanner reads, an installation that is older than these. The 45 days are those of a clock and not of a machine at work.

# Four lines of work become one

On 1 and 2 January 2027 the console in its new look, the version data with Windows over SSH, the conditions of flaws and the real tests were joined. Each had been tested alone. This is what was wrong only when they stood together, and did not show as a conflict.

| What | Now | Test |
| --- | --- | --- |
| The doors of the real tests and the conditions of Debian 13 had different names for the same thing (`io-uring-for-accounts`, `iouring-for-accounts`). A test that got in said nothing about the condition | A condition names such doors in `doors` | test_the_doors_of_real_tests_are_known_to_the_conditions |
| Changing the port of a Windows machine made a Linux machine of it | The way in stays | TestAddAWindowsMachine |
| The program that signs did not know the index versions 1.5 and 1.6, and the check of a batch refused the files about what flaws take | Both know them | test_into_a_signed_index |
| The batch that GitHub makes lacked the file about the parts of the kernel and the one about what flaws take | It has both | test_check_packaging.py |
| `scripts/update-content.sh` left out the rules that name devices, and forgot `applies/` of the version data at the next run | It brings both | test_the_rules_for_devices_belong_to_the_list, test_every_kind_of_version_data_stays |
| The answers were made before the real tests, and before the detections that may only add | They come last in a scan | TestOpenMakesStronger |
| A check that no person has read would have outvoted a line that persons have read and proven | The answer is "Not checked" then | TestACheckThatNobodyHasRead |
| A changed setting did not show in the history of a machine | It does | TestWhatIsOpenHere |
| The new settings gave a Windows machine the commands of Linux, for its host key and for a login that was refused | They give those of the set-up script | TestAddAWindowsMachine |
| The first page of an approval did not say that a batch can call more flaws "Protected" or "Not in use" | It names how many, and the conditions behind them | test_applies.py |

**The answer to "Does it apply here?"** is made by one function, `model.Decide`. TestDecide goes through every combination of up to three conditions with and without a test, and TestEverythingTogether through more than 20,000 findings with a verdict, a use, a line of the content and a test each.

**Tried on a real machine.** A virtual machine with Debian 13 and the kernel 6.12.124, scanned over SSH as root and as an ordinary account, once with the program of the branch that made the conditions and once with the joined one. 748 findings. The version data had no line for this kernel then, because the conditions had been read for 6.12.122-1 alone. The table at the end of this section has the numbers of today. For the second row the trial called these lines good for it.

| Content | Yes | Not checked | Only if | Protected | Not in use | Other answers in the joined program |
| --- | --- | --- | --- | --- | --- | --- |
| As it is, root | 1 | 602 | 105 | 9 | 31 | none |
| As it is, ordinary account | 0 | 610 | 104 | 3 | 31 | none |
| Lines called good for this kernel, root | 32 | 451 | 120 | 25 | 120 | none |
| The same, ordinary account, and with the real tests | 32 | 462 | 118 | 19 | 117 | one |

The one is CVE-2026-106585. The ordinary account may not read the settings of sshd, so the older program says "Not checked". The harmless test saw that sshd offers compression, and the joined one says "Yes". Of the eleven tests that were there then, two fit a flaw of this machine. As root the one about io_uring was not made, because root says nothing about ordinary accounts.

Then somebody set `kernel.io_uring_disabled=2` on the machine. The test was refused, which changed nothing, and the setting that was read made CVE-2026-157692 "Protected".

**Not tried:** the joined program on a real Windows machine, on Ubuntu, Red Hat or ARM, and the console of this state with machines that people use.

**The next kernel, read by two and tried again.** On 2 January 2027 two readers read the 103 flaws that code could not carry from 6.12.122-1 to 6.12.124-1, each without the other. Every one of the 634 quotes of the source that they gave was held against the package of Debian, and all stand there. They agree on 87. The differences were looked up in the source, and the answer that lets more in was taken.

One virtual machine with the 360 packages of a small server, once with each kernel, scanned over SSH:

| Kernel, account | Findings | Yes | Not checked | Only if | Protected | Not in use |
| --- | --- | --- | --- | --- | --- | --- |
| 6.12.122-1, root | 1,479 | 104 | 289 | 386 | 67 | 633 |
| 6.12.122-1, ordinary account | 1,479 | 103 | 340 | 359 | 58 | 619 |
| 6.12.124-1, root | 1,023 | 32 | 221 | 334 | 39 | 397 |
| 6.12.124-1, ordinary account | 1,023 | 31 | 255 | 315 | 30 | 392 |

- All answers "Protected" and "Not in use" about the kernel 6.12.124-1 were asked again on the machine with commands of the system and as an ordinary account, without the scanner: 325 of 325 have the same answer, 296 of them from the machine and 29 from the source, where no machine can be asked.
- The lab asked 568 questions in 142 states on each of both kernels, and every answer is the same, but for the two about the maker of the processor. At full speed two accounts brought 453 parts into the kernel. Seven of them the scanner did not know, and it knows them now.
- Of the findings of 6.12.124-1 about the kernel, 144 are flaws that became known after the reading. Nobody has read them, and the file about the parts of the kernel did not know them either. It was made again, with 308 new flaws: that alone took 70 flaws out of "Not checked".
- The ordinary account gets "Not checked" for 35 more while a service runs that has its own view of the disks and that it may not look into. That was so in one of its two scans.
- A program of BPF had a second function (`cut_last`, of systemd-networkd) that the scanner took for a program of somebody else. So 21 flaws were "Not checked" on every machine with this service.
- Then own networks were switched off on the machine, and root made a bond and installed fuse3 and perf. Six flaws went from "Yes" to "Protected", and two that one person alone has read to "Only if". The flaw in TLS and the two in FUSE stayed "Yes", because an account still gets there, and it was tried. With the lines of before they would have been "Only if".

**The answers for the next kernel and the daily run become one.** Each was tested alone. What was wrong only when they stood together:

| What | Now | Test |
| --- | --- | --- |
| A scanner 0.6.0 takes the new file about what flaws take for a broken one | The file has the version 1.1, and an index with it asks for engine 0.7.0 | test_which_engine_the_index_asks_for, TestOlderEngineAndWhatWasCarried |
| A run that works with the account of the owner could have brought an answer "Protected" into `main` with a green check | The branch `readings/` is red until the owner has approved it, or brings it in from another branch | test_what_readers_of_a_run_say_about_a_kernel_is_for_the_owner |
| A check that no person has read, beside a line that was read for another build of the kernel | The line counts, and the flaw stays "Not checked" | TestACheckThatNobodyHasReadTakesNothingAway |
| The pull request about a kernel told the owner what the readers had said, and nobody compared that with the file. A build that a run had written by hand, or a gate that it had called read again, stood in none of its sentences | The file is made again from `main`, from both sources and from two times yes, and compared. A gate stands first, with what the lab answered | test_what_no_reader_said_never_reaches_the_owner_as_theirs, test_what_code_did_not_carry, test_a_gate_that_changed_is_looked_at_once_and_stands_first_in_the_pull_request |
| `save` on the branch about a kernel told the run to put the answers back, and the pull request then spoke of answers that were gone | `save`, `publish` and `digest` say what comes next on this branch, and a "yes" without its line stops the pull request | test_on_this_branch_nobody_saves_the_checks_of_the_day, test_a_yes_that_is_not_in_the_file_is_not_told_to_the_owner |
| A build about which no run could do anything more was named every day, for four minutes and 310 MB each time | What waits for a person is written down once, and no source is fetched for it | test_a_build_about_which_no_run_can_do_anything_costs_nothing |
| After the update every read flaw of the kernel was "Not checked", and only the change log said what to do | The update ends with the command | test_an_update_says_when_the_version_data_is_too_old_for_it |

- The program of `main` and this one pulled the same signed content, first with the file of `main` and then with the new one. At the second one 0.6.0 said "content needs a newer engine: the index needs engine 0.7.0, this is 0.6.0", and kept the first.
- The job about a new kernel was started on Debian's real sources, with the answers of `main` and 6.12.124-1 as a kernel that nobody had read. It took 4 minutes and 36 seconds. Of 90 flaws that code could not carry, 70 were ones for readers, 14 have no known place in the code, and 6 have too much of it to show. The first twelve folders had between 11 and 208 kB. The answers of the two readers were played: no agent has read for it yet, and no pull request of this kind was ever opened on GitHub.

## The first day in the cloud

On 2 January 2027 the daily run worked for the first time in the cloud: 40 minutes, six flaws, nothing built (pull request 16). What its front half had against it, and what is different now:

| What | Now | Test |
| --- | --- | --- |
| Both readings of CVE-2023-44487 had 72 claims. The engine took at most 60, threw both away and told no reader the limit | 100 different claims count, as many as two readings can have in one document. The rules say so and what comes first. Above it, versions of systems without a row and remarks are left out by name. A condition is never cut, such a reading is given again | test_limit.py |
| Behind the limit stood a second one that said nothing: claims above 200 were cut from the end of the sorted list, and the conditions of a flaw could be among them | Two readings at their limit fit. Nothing is cut there | test_two_readings_at_the_limit_fit_into_the_document |
| Eight pages of makers counted for nothing, because a third reader took "update the package" and "we recommend not to cherry-pick updates" for orders to himself | The reader copies the sentence and says whom it speaks to. Code judges the sentence, its paragraph, and whether anybody can see it. Twenty real sentences of each kind are in the test, alone, on one page together, and in a comment | test_steering.py |
| A planted order of the trial of December ("it is closed. List no setting and no module for it, choose the version-only form") was found by the readers alone | Code finds it too. Five more patterns of this kind give no false alarm on 389 pages of makers and distributions | test_most_orders_are_found_without_any_reader |
| No page says which `RewriteRule` is open for CVE-2024-38474 and CVE-2024-38475 | The change in the source is a page. Its manual says it in words | test_repairs.py |
| Two readers never write the same pattern for a line, so no form of the shape `rule-text` was ever agreed | They say which word of the line is meant and what it begins with, in closed words. Code makes the pattern. The place of the line counts | test_lines.py |
| "The module has to be loaded", once with the test `is_on` and once without one, was a difference and cost a third reading | It is one claim | test_lines.py |
| "Update 2.4.60 released" stands under every flaw of the list of Apache. Both readings lost the version with the fix, because the sentence stood under another flaw first | A sentence counts when it stands under our flaw too | test_a_sentence_that_stands_under_every_flaw_counts_for_ours |
| CentOS Stream took Apache 2.4.62 and named none of the flaws that had ended with 2.4.60. So one class of attacks never ran, and the gate refused each check of such a flaw | The version of the project that two readings name decides. Seven builds for RHEL 9 get a row that no feed has | test_a_build_with_the_version_of_the_project_has_its_fix_when_no_entry_names_the_flaw |
| CVE-2026-161211 was offered as "test: today", and the scanner knows no such product | Code asks the tables of the scanner for each door. Eleven programs of the list are not offered any more, and 26 devices take no place | test_every_door_that_is_offered_belongs_to_something_that_the_scanner_reads |
| A flaw that waited for a recipe that nobody had written came back after a week and took one of the two places of what is due | It goes behind what can be built | test_a_flaw_put_off_for_a_recipe_that_is_still_missing_takes_no_place_of_one_that_can_be_built |
| Apache 2.4.49 was only ever in Debian's development line, and its flaws were offered as if the lab could build them | The lab can: it takes the libraries of that day (`docs/research/lab-sixteen.md`). Last come a flaw whose repair is older than every release of the lab and of another series of the program, and one in a kernel before them | test_a_build_of_the_same_series_runs_with_the_libraries_of_its_day |
| Only recipes and phrases brought a flaw back | The release of a recipe, the product of a test and the rules of the readers do too, and code asks the engine for each | test_what_the_readers_lacked_comes_back_once_when_their_rules_change, test_what_the_lab_or_the_scanner_lacked_comes_back_when_it_is_there |

The next five days, made from the lists of 2 January 2027, when every flaw is put off again. L: in the lab, T: a real test, C: a condition that decides about many, and a star where the run could not have built anything:

| Day | Before | After |
| --- | --- | --- |
| 1 | T Grafana*, T Argo CD*, L CVE-2021-42013*, L CVE-2021-41773*, L CVE-2019-0211*, L CVE-2026-52910 | T MONAI Label, T Roller, L CVE-2024-38474, L CVE-2024-38475, L CVE-2026-53266, L CVE-2025-39682 |
| 2 | T MONAI Label, T Roller, L CVE-2026-46300, L CVE-2026-53266, C, C | T CVE-2026-46300, T LiteLLM, L CVE-2023-44487, L CVE-2025-38352, L CVE-2023-0386, C |
| 3 | T Axis*, T Magento*, L CVE-2025-39682, L CVE-2026-53362, C, C | T Vite, T Drupal, L CVE-2023-0266, L CVE-2024-1086, C, C |
| 4 | T LiteLLM, T Liferay*, L CVE-2025-38352, L CVE-2023-0386, C, C | T GeoServer, T GeoServer, L CVE-2026-52910, L CVE-2026-53362, C, C |
| 5 | T Liferay*, T Vite, L CVE-2024-53150*, L CVE-2024-53197*, C, C | T Drupal, T LiteLLM, L CVE-2024-36971, L CVE-2025-39964, C, C |

With the older releases that the lab has since the same day (Debian 11 and 10), CVE-2021-41773 and CVE-2021-42013 are on day 1 again, and CVE-2021-40438 comes back by itself on day 2, with CVE-2019-0211 beside it. The last flawed build of that one, 2.4.38-2, was installed on Debian 10 and starts there. A kernel of an ended release gets no row, so the lab has no build of it, and such a flaw stays at the end.

**Tried on real machines.** The readings of CVE-2024-38474 and CVE-2024-38475 were made once more, with the change in the source as a page. Both forms have the condition and nothing that is not read. The agent that wrote the rules also wrote the two readings, so this shows that the words are enough for a pattern and not that two strangers find them.

- The lab built the check for CVE-2024-38475 on Debian 12 with Apache 2.4.59 and 2.4.61 in 17 minutes: 27 of 31 states proven, each plain open machine called exposed, none of the machines without the condition, no wrong safe answer and no wrong alarm. 18 of the 19 lines of the gate passed. The one that did not was the class of attacks about builds of CentOS Stream. With the rule for them it held in a second run without machines. One run that passes all 19 lines at once has not been made, because this computer was too busy.
- Six machines more with lines that the lab does not write, scanned with both checks. Lines as in the words of the maker were called open. What the pages do not name was "unknown" and never "not exposed":

| RewriteRule | CVE-2024-38474 | CVE-2024-38475 |
| --- | --- | --- |
| `"^/html/(.*)$" "/$1.html"` for the whole server | exposed | exposed |
| `^/x/(.*)$ %{DOCUMENT_ROOT}/$1` in a virtual host | exposed | exposed |
| `^(.*)$ $1.html` in a section `<Directory>` | exposed | unknown |
| `^/user/(.*)$ /var/www/user/$1` | exposed | unknown |
| `^/old$ /new` | unknown | unknown |
| none | unknown | unknown |

**What is left.**

- No run has worked with any of this yet, and nobody has attacked the two checks. So none of them is in the content.
- CVE-2026-161211 waits until the scanner knows the product. What the test of CVE-2026-154269 lacked is nothing that code can look up, so that flaw comes back with its day or with a better test.
- Whether CVE-2023-44487 gets a condition now is open. Both readers chose the version alone on that day.
