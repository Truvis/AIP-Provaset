---
name: build-checks
description: Build checks for flaws and prove them in the lab. Use it for the daily run, and when somebody asks to build a check for a flaw by its number, for example "build a check for CVE-2024-38474".
---

The procedure is `docs/RUN-PROMPTS.md`, and nothing of it is repeated here. Read section 1 and section 2 in full before anything else.

- **Without a number:** do the daily run of section 2.
- **With one or more numbers:** do section 2 for these flaws only, without the work list of step 2. The branch is `daily/` with the first number behind it, and the ledger gets `--run by-name --from by-name`. A flaw that has a check already is one for the skill `refresh-checks`, because only that run may change one.

When `docs/RUN-PROMPTS.md` cannot be read, stop and say so. Do not work from memory.
