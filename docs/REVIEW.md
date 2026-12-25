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
