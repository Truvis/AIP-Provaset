# Reading flaws in packets

How "Does it apply here?" gets its answers for many flaws at once: who reads what, what code does before and after, and what has to be so before an answer may say "Protected" or "Not in use". For the one who leads the lane. `docs/AUTHORING.md` section 9 says what an answer is, and everything there holds here.

A wrong "Protected" is the worst mistake in this product. So every step here can only make an answer more open, and the last one before a scanner is a person.

## 1. The way of a flaw

| Step | Command, in `pipeline/` | What comes out |
| --- | --- | --- |
| 1. Packets | `python -m provaforge.applies packets --rows DIR --servers DIR --first openssh,rsyslog --most 600` | `work/readings/packets/NAME/first` and `/second`, and the answers of code |
| 2. Read | one fresh agent for each folder, with the path of the folder and nothing else | `answer.json` in each |
| 3. Join | `python -m provaforge.applies join NAME` | status 3: a folder `third`. Read it and start the command again. Status 4: the packet was thrown away. Status 0: `data/applies/packets/NAME.jsonl` |
| 4. Lot | `python -m provaforge.applies lot draw debian-12`, then `lot hear 1` | `data/applies/lots.jsonl`. Until the lot is clean no answer says more than "Only if" |
| 5. A person | looks at the ten that `lot status` names, and merges | |

`--rows` is a directory with version data (`debian-12.jsonl.gz` and so on, from `provaforge bundle`). `--servers` has for each system the packages of usual servers, lines `PROGRAM SOURCE`, as `dpkg-query -W -f '${Package} ${source:Package}\n'` prints them.

A run of the first step takes half a minute for a program and is long for 100 of them. It goes on where it broke off, and several can share the work with `--only A,B`. Then `--pack` makes the packets of the small programs and counts. It keeps each archive only while it reads it. Of `work/readings` keep `packets` until the lot is done: the lot takes its texts from there.

## 2. What a reader gets

`README.md` with the task, the conditions that exist, the questions that a new one can ask, and the form of the answer. Then parts of at most 56,000 characters, because that is what an agent can read at once. Each flaw has its text, its repair, the functions that the repair changes, what leads there through the whole source, and what is different in the other systems.

- **All systems side by side.** One reading answers a flaw for every system that has it. Where the code is the same on the whole way, two systems are one case. That is rare: of 52 flaws of openssh three were the same in two of four systems. Everywhere else the reader sees the difference and answers for each.
- **The repair.** From a patch of Debian or Ubuntu that names the flaw, or from a commit that one of the lists names. Else code looks for the commit whose words are most like the flaw, shows at most two, and calls them a guess.
- **What is open today.** The version data can be a week old. Debian's page of the flaw and Ubuntu's archive are asked again, so a flaw that was repaired meanwhile goes to no reader, and one that came to another system goes along.

## 3. What code answers before anybody reads

Only for a repair that is known, never for a guess, and only for C and C++: a program in Go or Rust has code of other source packages in it. Such a line has `"by": "code"`, and waits for the lot like all others.

- **Not in this source.** No file of the repair is there, in any directory, and the name of none of its functions stands anywhere.
- **In no program.** The debug symbols of a package name every file that was compiled and every function in it. Those of all packages were read, and none has a file or a function of the repair. A package without symbols is fetched, and may have no program in it. Ubuntu keeps its symbols on a site without https, so this is said for Debian alone.
- **The same code was read** for another system: the flaw, everything that leads to it, and everything that it uses in its file.

And for every flaw whose file is in some packages of its source only, code adds one condition: one of these packages is installed. On a server without them the flaw is "Not in use" one day, whatever else it takes.

The first form of this was wrong on the real packages, three times: krb5 keeps the symbols of its libraries under another name, sqlite3 is compiled from one file that is made of all others, and Go links what stands elsewhere. So **look at the answers of code yourself before you commit them**: `packets --pack` writes them into `data/applies/packets/by-code.jsonl`, each with a sentence about what was looked at.

**Three kinds of flaws go to no reader and stay "Not checked":** those with a number and no word anywhere, those whose code is found in no system, because nobody knows the repair or it is in another source, and those that somebody has proven and that serve as hidden known answers. A reader who has the description alone makes the mistakes that this is all about. `packets --pack` counts them.

## 4. How two readings become one answer

Code compares what an answer does on a machine, not its words: two names for one question are one thing, and "somebody has to do something" is one thing.

- **A third reader** gets a folder for every answer that can be "Protected" or "Not in use", and for every difference. The folder says nothing of the other two.
- **The answer that lets more in counts.** Two against one is no majority: the way that one of them saw belongs in, and a condition that one of them did not need goes out.
- **Who cannot tell** leaves nothing calm behind. The flaw is "Not checked".
- **No line, no answer.** A condition that shuts a flaw out needs a line of the code that shows it, copied. When it stands nowhere, the answer counts as "cannot tell".
- **A new condition has no proof.** It says "Only if" until somebody has tried it (AUTHORING section 9). What was proven on Debian 13 is proven for Debian 13. For another system the proof goes into `data/applies/proofs.jsonl`.

## 5. The hidden known answers

Five flaws in each packet have an answer that somebody has proven. No reader knows which. At least two of them are open. Who calls an open one shut, or puts two conditions too many on the others, cannot be believed: the whole packet is thrown away, with both readings, and its flaws get a new packet with another name.

This repository is public. So the file with them lies outside of it, with the one who leads the lane:

```bash
export PROVASET_KNOWN_ANSWERS=/somewhere/else/known-answers.jsonl
```

```json
{"package":"openssh","cve":"2099-0001","system":"debian-13","version":"1:10.0p1-7+deb13u4","all":["ssh-tunnels"],"open":false,"proof":"what was tried, where, and what came back"}
```

`open` is whether the flaw can be used with the settings that come with the package. What went into which packet is written beside that file. Nothing of it may come into a folder, a commit, a pull request or a message. **A program without five such answers gets a packet without them**, and then none of its answers can go into a lot. So for a new program somebody first proves ten on the package. A packet of many small programs takes known answers of any program.

## 6. The lot, and when everything stops

300 calm answers of each system are drawn and read by somebody fresh. All of them, when there are fewer. They are mixed with known answers that are open, and the folder does not say what it is.

- **Nobody can draw again until it fits.** The seed comes from the packets and from the line before in `lots.jsonl`, and both are written down. `check` draws every lot again, and a changed line is an error.
- **Commit `lots.jsonl` after every step**, and push it. A line that was taken out of the middle is an error, and one that was never pushed leaves no trace.
- **Where the fresh reader lets more in**, look at the source, and write down who was wrong: `lot settle 1 CVE-... --wrong ours --why "..."`. When nobody is sure, it was ours.
- **One wrong answer of ours fails the lot.** Find the cause, read its packet again, write the cause down with the test that holds it, and draw a new lot.
- **A wrong answer after a release** is written down with `lot wrong`. It loses its checker at once. **With two of them everything stops:** no packet, no join, no lot, and no answer of any packet says more than "Only if", until `lot cause` names a test for each.
- **A packet that changed after its lot** has no checker any more.

Nobody writes `checked_by`. It is worked out from `lots.jsonl` whenever a file is packed, and the scanner makes "Only if" of every line without one (`internal/applies/lot_test.go`).

## 7. What a reading costs

Counted for the first 600 flaws on 2 January 2027, see the table in `docs/research/readings-stage-1.md`. Ask for the numbers of today with `packets --pack`.

- A packet is one agent. The larger it is, the less each flaw costs, up to about 120,000 tokens.
- Start an agent for each folder and do not wait beside it. Waiting costs more than reading.
- A third reading costs as much for a flaw as the first. So a sharp question in the README saves more than a cheaper reader.

## 8. The kernel

Flaws of the kernel go the same way in the same folders. What makes them is another command, because a source has 1.3 GB and the developers of the kernel have a record for each flaw:

```bash
python -m provaforge.applies kernel --release ubuntu-24.04 --build 6.8.0-163.163 --rows DIR --most 200
```

- **The build** is the newest one that machines have. Each answer holds for this build, and code carries it on (AUTHORING section 9.1).
- **What nobody reads:** a flaw that somebody has read for any release, a part that this kernel does not have, code for another processor, a record younger than 15 days unless attackers use the flaw (`--attacked FILE`), and what the build repairs that Ubuntu has in "Proposed". On 2 January 2027 the coming build 6.8.0-166.166 repaired 535 of 1,714 open flaws, and 276 of the 640 that would have been read.
- **The order** is by folder of the kernel, those first that most of the other systems in `--rows` have open. `--only FILE` names the flaws instead.
- **A reader sees** the record of the developers with their reasons for who can reach it, the commit that repairs it, the part of the kernel with its settings in this build, and everything that leads there through the whole source, up to 60 pieces.
- **The conditions** are those that flaws of the kernel take already, and a new one can ask for a setting of the build. None of them is proven for Ubuntu yet.
- **After the join** write down the places of what was read, from the file that `whole` makes: `python -m provaforge.applies places FILE --read 6.8.0-163.163`. Without them nothing is carried to the next build.
