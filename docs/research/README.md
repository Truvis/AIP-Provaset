# Research

| What | Where |
| --- | --- |
| Feasibility study: can this be built, sources, limits, cost, licensing, with appendices A to D | `feasibility/report/` |
| Three architecture proposals and their reviews | `feasibility/design/` |
| Pilot plan for months 0 to 3 | `feasibility/pilot/` |
| What users of vulnerability scanners value | `users.md` |
| What reports have to do | `reporting.md` |
| How to reach broad coverage, and 60 ranked CVEs | `coverage.md`, `candidates.json` |
| 311 public lists: about flaws, and about products, devices and settings | `sources/flaws.md`, `sources/things.md`. The current state stands in `sources/register.yaml` of the repository, readable in `docs/SOURCES.md` |
| For which attacked flaws a harmless test is possible, and what public test scripts do | `real-tests.md` |
| Questions to publishers, as letter drafts | `sources/letters.md` |
| How much the public lists change in a day and in a week, for the limits of version data | `version_data_changes.md` |

The complete archive of the feasibility study, with the notes of every topic, the scripts and their results, is on the branch `research-archive`.

**That branch is off limits for everybody who writes detections or engine code, people and agents alike.** It holds detailed notes on how other scanners work inside. Provaset matches functions and never uses the code, checks or text of another product. Keeping those notes away from the authors is what makes that credible.

Keep this repository private while it holds the research. Some samples quote vendor advisories whose text is not free to publish. Nothing here is legal advice.
