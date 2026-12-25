def sub(path, pairs):
    text = open(path).read()
    for old, new in pairs:
        assert text.count(old) == 1, (path, text.count(old), old[:100])
        text = text.replace(old, new)
    open(path, "w").write(text)

sub("docs/AUTHORING.md", [
("`authored_by` is `human` or `pipeline`. The pipeline fills",
 "`authored_by` is `human`, `pipeline` (assembled by vforge) or `ai-assisted` (drafted by a model outside the pipeline). The pipeline fills"),
("A reviewer adds their name to `reviewed_by` before the merge.",
 "A reviewer adds their name to `reviewed_by` before the merge. The release step refuses a detection without one, and the scanner marks its findings as unreviewed."),
("| fixed version commands: `nginx -v`, `sshd -V`, `httpd -v` | unknown |",
 "| fixed version commands: `nginx -v`, `sshd -V`, `httpd -v` | absent when none of the product's known binaries exists, else unknown |"),
("- An expression that fails at run time, for example a lookup of a key that is not in a map. No fact is missing in that case, so `missing_facts` is empty and the reason is in the finding's `notes`.",
 "- An expression that fails at run time, for example a lookup of a key that is not in a map. The finding's `missing_facts` names the fact that the failing part read (for a missing key, `kv.<path>`), although that fact was collected, and `notes` has the error."),
])

sub("docs/ARCHITECTURE.md", [
("1. **Plan.** `os` and `pkg` are always collected. The other fact requests are the union of `requires` over the loaded detections, with duplicates removed.",
 "1. **Plan.** `os` and `pkg` are always collected, and they come first. Then the scanner asks for the products that version rows still need, and last for the `requires` of the detections whose rows say \"affected\". Facts that no verdict depends on are not read."),
("Exit codes: 0 no `exposed` or `potential` finding, 1 at least one, 2 usage or runtime error, 3 content verification failure.",
 "Exit codes: 0 no `exposed` or `potential` finding, 1 at least one, also when another target failed, 2 a usage or runtime error or a target that could not be scanned, 3 content verification failure. `docs/SPEC.md` section 8.1 has the full table."),
("| Merged detections | `release` refuses drafts. The key",
 "| Merged detections | `release` refuses drafts and detections that name no reviewer. The key"),
("sets the expiry, refuses `draft` items and signs with an Ed25519 key.",
 "sets the expiry, refuses `draft` items and detections that no person has reviewed, and signs with an Ed25519 key."),
])

sub("docs/RUNBOOK.md", [
("Install release keys only. A development key such as `dev-1.json` may be present in `content/keys/` of a checkout that was signed for the lab. It must never reach the trust directory of a scanner that pulls content you did not sign yourself.",
 "Install release keys only. A development key such as `dev-1.json`, which `make content-release-dev` writes to `dist/content/keys/`, must never reach the trust directory of a scanner that pulls content you did not sign yourself."),
("""state="$(mktemp -d)"
bin/vscan content pull --source content --trust content/keys --state "$state"
bin/vscan content status --state "$state"
make docker
make e2e
```

`content-release-dev` runs the pipeline's release stage with the development key. The stage lints every detection with `bin/vscan`, refuses drafts, rebuilds `content/index.json` with the next `content_version` and a 14 day expiry, writes `content/index.json.sig`, and writes the public key to `content/keys/dev-1.json` when it is not there. When any detection fails a check it writes nothing. Content signed this way is for your own scanners only.
""",
"""state="$(mktemp -d)"
bin/vscan content pull --source dist/content --trust dist/content/keys --state "$state"
bin/vscan content status --state "$state"
make docker
make e2e
```

`content-release-dev` copies the detections to `dist/content` (git-ignored) and runs the pipeline's release stage on the copy with the development key. `content/` is not touched, so an index signed with a throwaway key cannot be committed by accident. The stage lints every detection with `bin/vscan`, refuses drafts, writes `index.json` with the next `content_version` and a 14 day expiry, its signature, and the public key under `keys/`. When any detection fails a check it writes nothing.

The target passes `--allow-unreviewed`, which switches the review gate off for a key whose id starts with `dev-` and prints a warning that names every detection no person has reviewed. Reports mark their findings. Content signed this way is for your own lab only.

`make clean` removes `dist/`, and the next release starts at version 1 again. A state directory that has seen a higher version refuses it as a rollback, which is correct. Use a new state directory.
"""),
("2. Start the release: merge a change under `content/detections/`,",
 "2. Every detection in `content/detections/` must name its reviewer in `provenance.reviewed_by`. The release stage refuses the whole release when one does not. The seven samples name nobody today, so the first real release needs their review first.\n3. Start the release: merge a change under `content/detections/`,"),
("3. If the environment has required reviewers, approve the run.\n4. The run lints", "4. If the environment has required reviewers, approve the run.\n5. The run lints"),
("5. Review that pull request: the entries", "6. Review that pull request: the entries"),
("6. Merge. Do not edit either file by hand and do not let a merge tool", "7. Merge. Do not edit either file by hand and do not let a merge tool"),
("7. On one scanner, pull and check:", "8. On one scanner, pull and check:"),
("""**Bringing an id back.** The revoked list carries over from each index to the next, and the release stage has no option to take an id off it. Until it has one, a corrected detection for the same id needs a hand edit: remove the id from `revoked` in `content/index.json` in the same pull request that restores the detection. From that merge until the release pull request that follows is merged, the index on the default branch does not match its signature. Scanners reject it and keep the content they have, so merge the two without delay. This is the one case in which `index.json` is edited by hand.""",
"""**Bringing an id back.** The revoked list carries over from each index to the next. Merge the corrected detection, then start `content-release` by hand with the id in the `unrevoke` input. Locally the same is `make content-release-dev UNREVOKE="<ID>"`. The release stage takes the id off the list, and the detection is in the index again when its file is there and passes the gate. An id that is not on the list, or that is given to both inputs, is an error. Never edit `index.json` by hand."""),
])

sub("Makefile", [
("#   REVOKE  detection ids to add to the index's revoked list at release\n",
 "#   REVOKE  detection ids to add to the index's revoked list at release\n#   UNREVOKE  detection ids to take off that list\n"),
("REVOKE ?=\n", "REVOKE ?=\nUNREVOKE ?=\n"),
("		--allow-unreviewed $(foreach id,$(REVOKE),--revoke $(id)) $(RELEASE_ARGS); \\\n",
 "		--allow-unreviewed $(foreach id,$(REVOKE),--revoke $(id)) $(foreach id,$(UNREVOKE),--unrevoke $(id)) $(RELEASE_ARGS); \\\n"),
("""	$(VFORGE) release --content content --require-vscan \\
		$(foreach id,$(REVOKE),--revoke $(id)) $(RELEASE_ARGS)
""","""	$(VFORGE) release --content content --require-vscan \\
		$(foreach id,$(REVOKE),--revoke $(id)) $(foreach id,$(UNREVOKE),--unrevoke $(id)) $(RELEASE_ARGS)
"""),
])

sub(".github/workflows/content-release.yml", [
("""        type: string
        default: ""

permissions:""", """        type: string
        default: ""
      unrevoke:
        description: "Detection ids to take off the revoked list, separated by spaces"
        type: string
        default: ""

permissions:"""),
("""      # The input reaches the shell through the environment and is checked
      # before use. It is never pasted into a script.
      - name: Check the revoke input
        id: revoke
""", """      # The inputs reach the shell through the environment and are checked
      # before use. They are never pasted into a script.
      - name: Check the revoke and unrevoke inputs
        id: revoke
"""),
("""          IN_REVOKE: ${{ inputs.revoke }}
        run: |
          set -f
          ids=""
          for id in $IN_REVOKE; do
            if ! printf '%s' "$id" | grep -Eq '^[A-Z][A-Z0-9]{1,15}(-[A-Za-z0-9]{1,32}){1,4}$'; then
              echo "::error::not a detection id: rejected"; exit 1
            fi
            ids="$ids $id"
          done
          echo "ids=${ids# }" >> "$GITHUB_OUTPUT"
""", """          IN_REVOKE: ${{ inputs.revoke }}
          IN_UNREVOKE: ${{ inputs.unrevoke }}
        run: |
          set -f
          checked() {
            ids=""
            for id in $1; do
              if ! printf '%s' "$id" | grep -Eq '^[A-Z][A-Z0-9]{1,15}(-[A-Za-z0-9]{1,32}){1,4}$'; then
                echo "::error::not a detection id: rejected" >&2; exit 1
              fi
              ids="$ids $id"
            done
            echo "${ids# }"
          }
          revoke="$(checked "$IN_REVOKE")"
          unrevoke="$(checked "$IN_UNREVOKE")"
          echo "ids=$revoke" >> "$GITHUB_OUTPUT"
          echo "unrevoke_ids=$unrevoke" >> "$GITHUB_OUTPUT"
"""),
("""          REVOKE_IDS: ${{ steps.revoke.outputs.ids }}
        run: make content-release REVOKE="$REVOKE_IDS"
""", """          REVOKE_IDS: ${{ steps.revoke.outputs.ids }}
          UNREVOKE_IDS: ${{ steps.revoke.outputs.unrevoke_ids }}
        run: make content-release REVOKE="$REVOKE_IDS" UNREVOKE="$UNREVOKE_IDS"
"""),
("#   1. A person merges a detection change into the default branch.\n",
 "#   1. A person merges a detection change into the default branch. Every\n#      detection must name its reviewer, or nothing is released.\n"),
])

sub(".github/workflows/ci.yml", [
("""      - name: Install the harness dependency
        run: python -m pip install "PyYAML>=6"
      - name: Build the scanner image
        run: make docker
      # The harness scans only containers it starts itself.
      - name: Run the lab harness
        run: make e2e
""", """      # The harness needs PyYAML, and "make e2e" signs a copy of the content
      # with a throwaway key first, which is the pipeline's release stage.
      - name: Install the pipeline
        run: python -m pip install -e ./pipeline
      - name: Build the scanner image
        run: make docker
      # Both scan only containers and files they make themselves.
      - name: Run the lab harness
        run: make e2e
      - name: Run the signed content loop and the pipeline loop
        run: make demo
"""),
])

sub("content/README.md", [
("The seven detections here were written by hand from primary sources on 2026-12-24 and 2026-12-25. A model did the writing. **No person has reviewed them yet**: `provenance.reviewed_by` and `validation.approved_by` are empty in every file, and none of them may lower a priority. Each file carries the tier it is meant to have once reviewed (`T3` or `T2`). Until a reviewer has gone through the checklist below and added their name, treat every file as a draft.",
 "The seven detections here were written from primary sources on 2026-12-24 and 2026-12-25. A model did the writing, outside the pipeline, so `provenance.authored_by` is `ai-assisted`. **No person has reviewed them yet**: `provenance.reviewed_by` and `validation.approved_by` are empty in every file, and none of them may lower a priority. Until a reviewer has gone through the checklist below and added their name, treat every file as a draft. `vforge release` refuses to sign them for that reason. `make content-release-dev` signs a copy for the lab with a development key, and every finding from it is marked as unreviewed.\n\nThree files are tier `T1`. That says one thing: the scanner gave the right verdict on the lab fixtures listed in `validation.fixtures`, which cover the vulnerable, the fixed and the feature-off state. It does not say that a person agreed, and it changes no priority while `may_lower` is false."),
("| `CVE-2024-6387.json` | T3 | OpenSSH sshd race.", "| `CVE-2024-6387.json` | T1 | OpenSSH sshd race."),
("| `CVE-2024-47176.json` | T3 | cups-browsed.", "| `CVE-2024-47176.json` | T1 | cups-browsed."),
("| `CVE-2021-23017.json` | T3 | nginx resolver.", "| `CVE-2021-23017.json` | T1 | nginx resolver."),
("""
`provenance.authored_by` is `pipeline` with the model named and `pipeline_version` null. The schema offers only `human` and `pipeline`; the files were written by a model outside the pipeline, and `human` would be false.
""", ""),
("- A detection with a condition is never `T2`, and a detection without one is never `T3`.\n- Nothing in this directory is `T1` today. The lab has fixtures for three of the detections; listing them and moving to `T1` is a reviewer's decision, not the author's.",
 "- A detection with a condition is never `T2`, and a detection without one is never `T3`.\n- `T1` follows from a lab run in which every listed fixture passed. `lab/test_e2e.py` checks that the listed fixtures cover the three states. Setting `may_lower` and `approved_by` is a person's decision and never follows from a lab run."),
("- [ ] Tier is `T2` without conditions and `T3` with them. `may_lower` is false. `approved_by` is empty unless this is a `T1` approval.",
 "- [ ] Tier is `T2` without conditions, and with them `T3`, or `T1` when `make e2e` passes on the listed fixtures. `may_lower` is false. `approved_by` is empty unless this is a `T1` approval."),
])

sub("internal/content/testdata/vectors/README.md", [
("| `private/rfc8032-test-1.private.json` | Private key file (published test value, see above) |\n", ""),
("1. Read `private/rfc8032-test-1.private.json`. The `private_key` field is the\n   standard base64 of the 32 byte Ed25519 seed.",
 "1. Build the private key in memory from the secret key printed in RFC 8032\n   section 7.1 (TEST 1). No private key file is stored here, not even this one."),
])

sub(".github/scripts/check_packaging.py", [
('note(f"{rel} names {clean}, which does not exist yet (owned by another builder)")',
 'note(f"{rel} names {clean}, which is not in this checkout")'),
])
