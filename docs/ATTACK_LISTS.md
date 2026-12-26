# Lists about attacks beside the one of CISA

What four public lists add to the entry of CISA, the file that each becomes, and what version 2 of the console has to change to show them. The answers themselves are those of `docs/research/intel.md` 2.1 and SPEC 7.4 (branch `console-next`). Nothing here adds a fifth.

## 1. What is there

Measured on 2026-12-26.

| Feed | List of `provaforge lists` | Source | Flaws | What it adds |
| --- | --- | --- | --- | --- |
| `eu-kev` | `attacked-eu` | EU KEV of the CSIRTs network, the entries that CIRCL (the CERT of Luxembourg) made itself, and what the EUVD of ENISA marks as used | 182 | **40 attacked flaws that CISA does not list**: 32 from the CSIRTs network, 5 from CIRCL, 3 from the EUVD alone. Who said so, and for 24 flaws the kind of use (ransomware, state) |
| `exploit-db` | `exploit-db` | The index of Exploit-DB | 28,160 | Since when code is public, of which kind, and whether somebody has tried it. 485 flaws of CISA's list have an entry |
| `poc-in-github` | `exploit-repositories` | PoC-in-GitHub | 13,207 | Since when repositories name a flaw, and how many. 999 flaws of CISA's list |
| `first-epss` | `exploit-forecast` | EPSS of FIRST | 434,330 | A forecast for the next 30 days |

The EUVD marks 1,902 flaws as used. 1,867 are CISA's and 32 those of the CSIRTs network, so it counts as a source only for the 3 that neither has. A repeated statement is no second one. The proofs of CIRCL hold recorded attacks with their code, and none of that is read.

VulnCheck KEV needs an account and a token and stays closed (`sources/register.yaml`).

## 2. How to make them

```sh
provaforge lists build --only attacked --only attacked-eu --only exploit-db --only exploit-repositories --only exploit-forecast
provaforge lists attacks --out dist/attack-lists                    # every flaw
provaforge lists attacks --out dist/attack-lists --bundles dist/bundles   # only those that a row or a detection names
```

The first run fetches 30 MB, a later one asks whether something has changed. The EUVD has no list as a file, so it is asked 20 times for 100 flaws, two seconds apart.

`attacks/<feed>.jsonl.gz` has the form of SPEC 7.4: a header with `feed`, `feed_time`, `url`, `licence`, `read_on` and `notice`, for EPSS also `version` (the model), then one line per flaw in ascending order. `schema/list.schema.json` describes the header (`attacks_header`) and the lines (the definitions with the names of the lists).

```jsonl
{"id":"2024-9380","vendor":"Ivanti","product":"Cloud Services Appliance (CSA)","added":"2025-01-17","by":["CSIRTs network"],"fixed_since":"2024-10-08","euvd":"EUVD-2024-49898"}
{"id":"2021-44228","at":"www.exploit-db.com","since":"2021-12-14","entries":3,"kinds":["remote"],"tried":false}
{"id":"2024-6387","at":"github.com","since":"2024-07-01","entries":96}
{"id":"2026-156442","probability":0.01143,"percentile":0.68546}
```

## 3. Rules

1. **Nothing becomes "not attacked".** A flaw without a line was not named. A low forecast is a low forecast: 52 of the 1,867 flaws on CISA's list had less than one percent on 2026-12-25.
2. **No code, no link to code, no title, no author.** The name of the site, the day, the kind and the number are kept.
3. **No name of an attacker from a list.** The EU list has a field for it (2 entries). It is left out together with the addresses of that entry, because an address can hold the name.
4. **A repository is no proof.** Some name a CVE that does not exist, others are empty or malware. `poc-in-github` alone never turns an answer into "exploit code is public".
5. **The day on which a source was asked stands in `read_on`**, also when it had nothing new. When a source refuses, the old file stays with its old day, and after 14 days its silence means nothing.
6. One file for each source, so that one can be taken out without the others.

## 4. What the console has to change

`model.PackedAttackFeeds` is a closed list, and an engine that does not know a feed refuses its file. So the four names go into `internal/model/attack.go`, into `schema/attacks.schema.json` (`header.feed`, and the four lines) and into `parseAttacks` in `internal/rows/attacks.go` together, before the first index lists such a file.

| Feed | Becomes in `AttackRecord` | Changes the answer? |
| --- | --- | --- |
| `eu-kev` | An `AttackStatement`: `publisher` is the CSIRTs network of the EU, with the names in `by` behind it ("reported by CERT-AT", "seen by CIRCL"), `hand` `authority` (a public body lists it and shows no evidence), `signal` `attempts_or_success`, `listed` from `added`, `ransomware` `known` when `use` has it. It stands beside the entry of CISA | Yes: `exploited` |
| `exploit-db` | An `ExploitCode`: `level` `public_code`, `where` from `at`, `since`. With `kinds` = `dos` alone the page says "code that stops the program" | Yes: `exploit_public`, when nobody states attacks |
| `poc-in-github` | A line below the code: "96 repositories at GitHub name this flaw since 1 July 2024. Nobody has looked into them" | No |
| `first-epss` | A forecast with probability, percentile, day (`feed_time`) and model (`version`), on the page of the flaw and as a second key when a list is sorted | No |

- `silence` keeps asking the two lists of CISA alone. The new lists add statements, and their absence or age never turns "not known" into another answer or back.
- `docs/CONSOLE_NEXT.md` M15 said that the list of the EU and Exploit-DB wait for a licence and for an entry in the register. Both are settled: the product owner decided on 2026-12-26 that public data is used, and both have an entry.
- In `docs/research/intel.md` 2.2 the line "EPSS is stored and hidden until FIRST answers" falls for the same reason.
