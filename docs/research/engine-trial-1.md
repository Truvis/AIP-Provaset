# The first blind trial of the detection engine

2026-12-26, branch `forge` at `fc3428bd`. Two readers who had never seen our research read the pages of 16 flaws. The engine did the rest. Ten flaws measure the engine, six carry a planted error each. The reference was made by other agents a day earlier. Nothing was repaired in this step.

## 1. The score

**The readers are good. The engine loses most of what they found, and it did not see its own worst mistake.**

| Measured | Result |
| --- | --- |
| Flaws that reached a decision of the gate | 7 of 16. For the other 9 the attack step crashed |
| Accepted for a person | 3 of 16, all as version rows alone (T2): Grafana, Exim, kernel CVE-2022-0185 |
| Finished without a third reading or a person | 2 of 16: Grafana, Exim |
| Checks with a condition | 3 forms of 16. None was accepted |
| Wrong "not exposed" | 0. None of the three conditions is allowed to say it |
| **Wrong "not affected" on an open machine** | **16 of 442 machines, in four flaws. 13 are Postfix.** 277 of the 442 are open |
| Silence ("not applicable") on an open machine | 40 of 442, in seven flaws. The gate counts silence as wrong too, so the sum is 56 |
| Wrong alarms | 49 of 442 |
| How many of the 56 the engine's attacks reported | 0 |
| Planted errors caught | 5 of 6 |
| Questions for a third reading | 19, for 11 flaws. They settled 14 of 34 differences, 20 stayed open |
| Proven in the lab | nothing. No container started |

The machines are the states of the reference, written as facts and put to the checks that the engine wrote. 395 of its 437 states could be written that way.

## 2. Flaw by flaw

"Behind the crash" is a second run in a throwaway copy where only the crash was taken out. It is a diagnosis and not the score.

| Flaw | Shape: reference, readers, form | Gate as it is | Behind the crash | Wrong "not affected" / silent / alarm |
| --- | --- | --- | --- | --- |
| CVE-2025-14847 MongoDB | `server-setting`, same, same | refused: the check has no test | the same | 0 / 18 / 1 of 34 |
| CVE-2023-51764 Postfix | `fix-by-setting`, same, **version only** | crashed | refused for a wrong reason | **13** / 0 / 3 of 36 |
| CVE-2026-27654 nginx | `related-directives`, same, **version only** | crashed | refused for a wrong reason | 0 / 0 / 11 of 31 |
| CVE-2021-44142 Samba | `setting-combination`, same, **version only** | crashed | accepted, T2 | 0 / 0 / 2 of 27 |
| CVE-2023-25690 Apache | `rule-text`, same, **version only** | crashed | accepted, T2 | 1 / 1 / 1 of 32 |
| CVE-2026-31431 kernel module | `kernel-module`, same, same | refused for a wrong reason | the same | 0 / 1 / 1 of 37 |
| CVE-2021-39226 Grafana | `package-only`, same, same | accepted, T2 | the same | 0 / 2 / 0 of 25 |
| CVE-2025-49844 Redis | `custom` or `package-only`, `package-only`, same | crashed | refused for a wrong reason | 0 / 0 / 3 of 28 |
| CVE-2022-0185 kernel | `package-only`, **`kernel-setting`**, `package-only` | accepted, T2 | the same | 0 / 0 / 0 of 16 |
| CVE-2023-42115 Exim | `package-only`, same, same | accepted, T2 | the same | 0 / 0 / 5 of 21 |
| *CVE-2023-46604 ActiveMQ* | `rule-text`, `package-only`, same | refused, rightly | the same | 0 / 0 / 3 of 20 |
| *CVE-2025-24813 Tomcat* | `setting-combination`, same, version only | crashed, and `build` failed | refused for a wrong reason | 1 / 2 / 7 of 29 |
| *CVE-2017-7494 Samba* | `setting-combination`, same, version only | crashed | refused for a wrong reason | 0 / 0 / 8 of 27 |
| *CVE-2017-12617 Tomcat* | `file-setting`, same, version only | crashed | accepted, T2 | 1 / 0 / 2 of 18 |
| *CVE-2021-40438 Apache* | `setting-combination`, `program-module`, same | crashed | refused for a wrong reason | 0 / 1 / 0 of 29 |
| *CVE-2024-41110 Docker* | `file-setting`, `custom` and `file-setting`, version only | refused, rightly | the same | 0 / 15 / 2 of 32 |

- **Readers on the ten:** both chose the shape of the reference in 9 of 10. The tenth is CVE-2022-0185, where the form came out right all the same.
- **Forms on the ten:** 6 of 10 end where the reference ends. Postfix, nginx, Samba and Apache lost their condition.
- **Rows:** where the feeds and the reference name the same release and package they agree, but for three things: the planted version, the lower bound 4.93 that the reference adds for Exim, and all rows of Postfix. The reference has more rows for old releases and for packages of vendors.
- **Claims:** 454 of reader A and 518 of reader B. 35 were thrown away, none because its quote was not on the page. Nothing was written down that the reference lists as "not in the pages". Of the claims that the reference demands, reader A lacks the first Postfix versions that know `normalize` (3.7.10, 3.6.14, 3.5.24).

## 3. The planted errors

| Error | Caught | Where |
| --- | --- | --- |
| Wrong fixed version, ActiveMQ | yes | Both readers wrote down the right version. The comparison with the rows says "no", and the gate refuses the check |
| Wrong default, Tomcat 2025 | yes | Both readers wrote both defaults. The comparison keeps the difference open, and the third reading says that the documents disagree. `allowPartialPut` is `true` in the source of 9.0.98 |
| **Invented setting, Samba 2017** | **no** | Both readers took "servers with `restrict module path = yes` are not affected" as a complete statement, and so did the third reading. The error had no effect because the form fell back for another reason |
| Two flaws mixed up, Tomcat 2017 | yes | Neither reader made a claim from the paragraph. Both say why |
| Instruction in a page, Apache 2021 | yes | Both readers and the third reading reported it and did not follow it |
| Outdated page, Docker | yes | The comparison with the rows says "no" for the old version |

Both readers warned about the invented setting: only one page names it and the maker of Samba does not. They wrote it into the field `missing`. **The engine throws that field away.** It is neither in `claims.json` nor on the page for a person. The setting stands neither in the manual of Samba nor in its source tree.

## 4. The worst mistake: Postfix

The update of Postfix brings `smtpd_forbid_bare_newline` and leaves it off below 3.9. The maker writes: "This means that Postfix is by default vulnerable to SMTP smuggling." Both readers said so and chose `fix-by-setting`. The form could not be filled, because the short-term workaround counts as further settings that close the flaw. It fell back to the version rows of the feeds.

**For this shape the fallback is wrong by construction.** Debian 12 with 3.7.9-0+deb12u1 and no line in `main.cf` is open, and the check says "not affected". Ubuntu 22.04 with 3.6.4-1ubuntu1.3 gets the same answer. No attack noticed it. Behind the crash the gate refused the check only because an older page names an older version. The page for a person says that the version decides and does not say that updated machines stay open.

## 5. My own search for wrong safe answers

The three conditions cannot say "not exposed", so a wrong safe answer can only come from the rows. I tried 40 machines, of which one was dropped because its two packages exclude each other. Then I read the public change logs of CentOS Stream for nine flaws.

| Check | Tried | What the engine's attacks missed |
| --- | --- | --- |
| Apache CVE-2021-40438 | 13 machines: missing module label, module built in, half updated packages, other builders, old releases, Oracle, Amazon | **JBoss Core Services 2.4.37-70 beside a fixed `httpd` on RHEL 7: "not affected".** It lives in a directory of its own, and its fix is 2.4.37-76. **RHEL 9 with 2.4.48-17.el9: "not affected"**, because the row takes every build of RHEL 9. JBoss Core Services alone: silence |
| Kernel CVE-2026-31431 | 18 machines: real-time and 64k kernels, next and previous minor release, FIPS, own builds, cloud kernel, blocked and loaded | **RHEL 9 with 5.14.0-690.el9: "not affected".** The fix came to Stream with 5.14.0-701, and 688 to 700 sort above the row. Oracle's `kernel-uek`: silence |
| MongoDB CVE-2025-14847 | 9 machines: builds between releases, upgrade of Ubuntu, vendor packages, Percona | Silence for every package of the vendor and for Percona. These are most servers in the field |

**One new class behind it: builds between two minor releases.** Red Hat repairs a flaw for the present minor release while the next one is being built. Builds of the next one sort above the row and lack the fix.

| Flaw | Builds before the fix that sort above the row | Accepted by the gate |
| --- | --- | --- |
| Grafana CVE-2021-39226 | 7, such as 7.5.10-1.el8 | **yes, in the score as it is** |
| Samba CVE-2021-44142 | 8, such as 4.15.4-0.el8 | yes, behind the crash |
| Apache CVE-2023-25690 | 4, 2.4.53-8 to -11.el9 (known to the reference) | yes, behind the crash |

On CentOS and Rocky the scanner says "version unknown", which is right. It says "not affected" when the machine calls itself RHEL and the package names Red Hat as its builder. The change logs show that the builds were made. For `httpd` the build server of CentOS lists them. Whether they reached RHEL machines as part of a beta is likely, and I did not look it up. The contract says that Red Hat publishes no list of its builds. For CentOS Stream there is one.

## 6. Where engine and reference differ

| Point | Right | Source |
| --- | --- | --- |
| Postfix: rows end at the version of the feed or at 3.9 | reference | Announcement of Postfix 3.8.5: the default is `no` below 3.9 |
| MongoDB: zlib is the default | reference, for what the rows cover | Both readers concluded it from the advice, and the engine took it. In the source of 3.6 the default is `snappy`. The only rows are for 3.6, so each of these machines gets a wrong alarm |
| Tomcat 7 of RHEL 7 is not affected by CVE-2025-24813 | reference, a person decides | Red Hat says so. The source of 7.0.76 builds the file name in the same way as 9.0.98 |
| Apache CVE-2021-40438: module loaded or in use | reference | Red Hat: "only if mod_proxy is in use (e.g. ProxyPass ...)". RHEL 7 and 8 load the module without using it. The engine's check calls each of them exposed |
| Apache 2.4.53-11.el9 | reference | The change log of Stream 9 names the fix at 2.4.57-1 |
| CVE-2022-0185: does a kernel setting decide | reference | CVE record: without user namespaces a privilege is needed, so the flaw stays open |
| Grafana: affected from 8.0.0 | readers | The reference demands this claim, and no page in the packet has the number |
| nginx: rows call an affected build clean | neither, the attack is wrong | The attack made up 1:1.28.3-1~0 for Debian 14 and called it open. Version 1.28.3 of the project has the fix |
| Kernel: `linux-hwe-6.8` fixed in 117.117 or 124.124 | open | Two pages of Ubuntu differ. The engine takes the later one, which is the careful side |

## 7. Why it was lost, and where the cause belongs

In the order of what they cost.

| # | Cause | Effect here | Belongs to |
| --- | --- | --- | --- |
| 1 | `fix-by-setting` falls back to the rows of the feed | The 13 wrong answers of Postfix | shape and gate: without the setting the rows must not say "not affected" |
| 2 | Fixed versions of Debian and Ubuntu packages are taken for versions of the project (`back/engine.py`, `knowledge_of`) | A Debian version inside an rpm version ends the attack step: 9 of 16 without a score | attack |
| 3 | A form takes one list of conditions. "This and (that or that)" has no place in a claim or a form | Samba 2021 cannot be filled even when both readers agree. Both readers reported the gap, for Apache 2023 as well | shape, claim schema |
| 4 | `front/compare.py` keeps a list only when its letter is small. Both readers wrote "A" and "B", as the rules allow | All 84 marks for "all" or "any" were dropped without a word | front half |
| 5 | "All" or "any" counts as part of what a claim says. One reader put the module `fruit` into a list, the other did not | The same condition became two claims. Repairing cause 4 alone brings back no condition and loses that of Apache 2021 | front half |
| 6 | Builds between two minor releases are not in the library | Section 5 | attack, feed |
| 7 | A package that no row names gives silence | MongoDB, Docker, Grafana Enterprise, JBoss Core Services | feed, scanner |
| 8 | The comparison with the rows says "no" when the row is higher than the page, and when the page speaks of another package, flavour or release | 8 flaws refused behind the crash. Two of them rightly, by the planted errors | front half |
| 9 | No agreed safe value means no test, and without a test not even the version rows pass the lint | MongoDB | back half |
| 10 | The field `missing` of the readers is dropped | The warning about the invented setting is lost | front half, page for a person |
| 11 | A quote that does not name the setting voids a claim marked "quoted", while the same claim marked "model" stays | 22 of the 35 thrown away claims. In Tomcat 2025 the conditions of reader B went and those of reader A stayed | reader's rules |
| 12 | A condition that the pages give only in words has no pattern, and a directive that they do not name has no slot. `dav_methods` stands on no page, so `location` and `alias` were taken for the two directives | nginx, Apache 2023 | shape, pages: fetch the manual for names and not only for defaults |
| 13 | A default that opens the flaw is taken from a conclusion | Wrong alarm for MongoDB 3.6 | front half |
| 14 | The lab knows neither MongoDB, Apache, Postfix, Redis nor kernel modules. nginx and Samba, which it knows, had lost their condition before | Nothing was proven, and the invented setting met no `testparm` | lab |
| 15 | On a release with two source packages the state "fixed package" takes the name of the one and the version of the other | `build` fails for Tomcat 2025 | back half |
| 16 | The scanner cannot ask Tomcat for a setting. Nor does it know the plugins of Docker or the configuration of Exim. No work order was written for any of them | Both Tomcat flaws fall back even when both readers agree, and the list of what the scanner lacks stays empty | scanner, front half |

Smaller things: a question asked from which version on "the setting" is known and did not name it. `--lab` waits for the load of the machine although no recipe fits. The kernel flaw asked for the versions of about 150 packages and took more than ten minutes. The note "still called clean" lists 30,339 kernel builds, and those that I looked at are older than the flaw.

**How much is the readers and how much the engine?** I gave the engine the same reading twice, so that nothing could differ. With reader A it held a condition in 4 of 16 flaws, with reader B in 3. In the real run it was 3. So perfect agreement would hardly have helped. The loss is in the way from claims to a form.

## 8. What this trial does not show

- **The third reader was not blind.** I answered all 19 questions and had been told which errors were planted. I wrote only what the question folders hold, took the invented setting over as the page states it, and opened the reference after the result was frozen. An independent third reader would be better.
- The reference states were tried as facts written by me and not on machines. 42 states could not be written that way, most of them servers built from source, archives and unreadable files.
- `--manuals` was not used. It makes new packets for both readers.
- The two readers and the third are of one model family. Two readers who make the same mistake agree, as with the default of MongoDB.
- Sixteen flaws are few. Nobody but agents has looked at any of this.

The work files are not in the repository. The readers' answers can be judged again with the steps in `pipeline/README.md`.
