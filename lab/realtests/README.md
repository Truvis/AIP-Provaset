# Proving real tests

A real test may only go out with a proof (`docs/REAL_TESTS.md` section 8). This makes it, on machines that are started for it and removed afterwards.

```
make build
lab/realtests/prove.py redis-no-login            # one or several names from content/tests
lab/realtests/prove.py --only "protected mode" redis-no-login    # one state, writes no proof
```

It needs Docker, Python with PyYAML, for a test with `rows` the packages of the pipeline, and the Internet for the packages. Behind a proxy that looks into TLS name its certificate in `LAB_CA_BUNDLE`. A test about a program takes two to five minutes, one about the kernel ten.

| Path | What it is |
| --- | --- |
| `prove.py` | Starts each machine, asks with `provaset try`, scans with `provaset scan`, asks 200 times in a row, reads the logs, writes `content/tests/<name>.proof.json`. When one thing does not fit, it says so and writes nothing. A detection that is not loaded, or a flaw of the test that no machine has, ends it too |
| `waiting/` | Tests that were changed and not proven yet. None of them is released. To prove one, move it to `content/tests/` and run `prove.py` with its name |
| `states/<name>.yaml` | The machines of one test, with what the test has to say on each |
| `detections/` | Checks for the flaws of the tests, by version alone, so that the scanner has a finding. For this lab only |
| `debian12.Dockerfile` | The base: Debian 12 as it came out, with an SSH server and the account `scan` |
| `vm/` | Virtual machines, for what a kernel or its settings decide. A container has the kernel of its host. `build.sh` makes the disks (300 MB, in `vm/images/` or in `RT_VM_DIR`), `start.sh` starts one in a container. With access to `/dev/kvm` they run at full speed, without it some ten times slower. The workflow `lab-proof` runs `prove.py` on a machine of GitHub, which has it |

## The file of the states

| Member | Meaning |
| --- | --- |
| `logs` | Files of the machine, or a command, that are read before and after the 200 runs |
| `rows` | For a program that is in no package, such as Drupal: the first line of `rows/programs-all.jsonl` of a release, and what it says about the flaws of the test. `prove.py --rows FILE` cuts them out of that file. The scanner takes version data from a signed release only, so `prove.py` makes one with a key for this run |
| `login` | Optional. A pattern for the lines that the login of the scan leaves. They are counted apart |
| `states` | The machines |
| `not_proven` | Sentences about what nobody tried. At least one |

| Member of a state | Meaning |
| --- | --- |
| `kind` | `open`, `shut`, `repaired` or `other`. Each of the four has to be there |
| `name`, `note` | For people |
| `install` | Commands that make the image. One after the other, and all of them have to work |
| `start` | Commands after the start, as root |
| `vm` | In place of an image: `debian12-old`, `debian12-new` or `debian13-new`. States with the same one share it, so each sets what it needs |
| `docker` | More words for `docker run` |
| `target` | Where to ask, when it is not the login: `https://{address}` |
| `wait` | Seconds until the program is ready |
| `software` | Commands that print the versions |
| `expected` | `open`, `shut` or `not_checked` |
| `finding` | Whether the scanner has to list one of the flaws there. Never in `repaired` and `other` |
| `row` | `true` for the 200 runs. One with an open door and one with a shut one |

**A test that can only say "open"** (no `shut_when`) has a state `shut` too, with `expected: not_checked`. And describe the open machines that it does not see, also with `not_checked`: they show why it may not say "shut" (`drupal-jsonapi.yaml`).

**"Shut" is the same flawed program, shut by a setting.** A repaired program is another thing, and stands under `repaired`, also when its door is open.

**"Other" has the door open for another reason:** another program with the same offer, or a kernel that the flaw never touched. It shows that nobody takes the door for the flaw.

A line in a log with a word such as "denied", "failed" or "invalid" ends the proof, when it does not come from the login. Look at it. When it comes from the question, the test is not harmless enough, or belongs to the class `touches`.

The journal of the virtual machines takes the audit trail of the kernel in, which Debian switches off by itself and Red Hat does not. A line that the question leaves there belongs into the proof, and never into the pattern `login`.
