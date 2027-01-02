# The first packets for "Does it apply here?": what code answers, what is left, what it costs

2 January 2027. Made with `python -m provaforge.applies packets` (`docs/READINGS.md`) for Debian 12, Debian 13, Ubuntu 22.04 and Ubuntu 24.04: openssh, rsyslog, dnsmasq, avahi and mariadb first, then the programs with the fewest flaws until 600 were together. Version data: Debian of 2 January, Ubuntu of 25 December, and what the lists of both say today. Packages: those of a server with web servers, databases, containers and mail, as their package managers named them on 25 December. **No packet was read for an answer.** One small one was read once, to try the form, and that reading does not count.

## 1. The numbers

| What | Flaws | Findings |
| --- | --- | --- |
| Chosen: 110 programs | 615 | |
| The source is larger than the run takes (llvm-toolchain) | 3 | |
| Repaired meanwhile | 1 | |
| Kept apart, because its answer was proven for the hidden known ones (openssh) | 1 | |
| **Looked at, and open today** | **610** | **1,270** |
| Code answers: not in this source (rsyslog, haproxy) | 0 whole ones | 5 |
| A number and no word about it anywhere | 11 | |
| Its code is found in no system | 89 | |
| **Left for readers, in 15 packets** | **510** | **1,063** |

- **Code answers almost nothing here.** Of the kernel 10 to 21 of 100 flaws are not built, which the settings show. A distribution does not list a flaw of a part that it does not build, or says itself that it does not matter. Beside the table code carries 6 answers that were read for Debian 13 to another system (five of sqlite3 to Ubuntu 24.04, one of glibc to Debian 12).
- **Readings that are left: 1,020** for two readers, and by the numbers of Debian 13 about 200 third ones. At 12 cents that is 122 and about 24 dollars, by size about 41 and 9.
- **The repair is known for 346 of the 510** from a patch of a distribution (175) or a commit that a list names (171), and guessed from the words for 152. For 12 the text names a function.
- **25 of the 510** have the same code on the whole way in two systems or more.

## 2. The packets

Tokens are characters divided by 3.4, and not counted by a model. "Known" says whether five hidden known answers are in it. A packet without them gives answers that stay "Only if".

| Packet | Flaws | Tokens | Tokens for a flaw | Known | Two readings at 12 cents, dollars | Two readings by size, dollars |
| --- | --- | --- | --- | --- | --- | --- |
| cups-1 | 23 | 65,262 | 2,837 | no | 5.52 | 1.84 |
| glibc-1 | 20 | 61,521 | 3,076 | no | 4.80 | 1.70 |
| many-1 | 45 | 133,322 | 2,666 | yes | 10.80 | 3.63 |
| many-2 | 48 | 129,387 | 2,441 | yes | 11.52 | 3.67 |
| many-3 | 49 | 128,768 | 2,384 | yes | 11.76 | 3.70 |
| many-4 | 44 | 135,097 | 2,757 | yes | 10.56 | 3.62 |
| many-5 | 39 | 129,204 | 2,936 | yes | 9.36 | 3.40 |
| many-6 | 40 | 128,410 | 2,853 | yes | 9.60 | 3.42 |
| many-7 | 39 | 132,384 | 3,008 | yes | 9.36 | 3.44 |
| many-8 | 31 | 75,571 | 2,099 | yes | 7.44 | 2.38 |
| mariadb-1 | 22 | 66,615 | 3,027 | no | 5.28 | 1.82 |
| mariadb-2 | 27 | 40,540 | 1,501 | no | 6.48 | 1.61 |
| openssh-1 | 23 | 79,000 | 2,821 | yes | 5.52 | 2.18 |
| openssh-2 | 28 | 77,162 | 2,338 | yes | 6.72 | 2.31 |
| rsyslog-1 | 32 | 109,146 | 3,410 | no | 7.68 | 2.75 |
| **All 15** | **510** | **1,491,389** | | | **122.40** | **41** |

- **The price at 12 cents** is the one that was measured for 103 flaws of the kernel in a row, for one reading of one flaw.
- **The price by size** is an estimate and was never measured: the tokens of the packet at the list price, the start of an agent, three steps beside one for each part, and 750 tokens written for each flaw. It says that a packet can be cheaper than 12 cents, because a reader opens seven files and searches nothing.
- **The third readings come on top.** On Debian 13 28 of 100 flaws of packages ended as "Protected" or "Not in use", and two readers differed in 16 of 100. So about 40 of 100 flaws need a third one.

## 3. What was wrong on the way, and would have cost answers

- **Code said "in no program" about nine flaws, and was wrong or had no proof for each.** krb5 of Debian 12 has the symbols of its libraries in a package with another name, so `pac.c` seemed to be nowhere. It is in every server with Kerberos libraries. sqlite3 is compiled from one file that is made of all others, so `fts5_index.c` has no name in the symbols, and its functions are in the library. Since then the functions count too, and every package with a program has to have its symbols. In the run above code says it about no flaw any more.
- **Code said "not in this source" about a flaw of runc and one of snapd.** A program in Go has code of other source packages in it. It says nothing about Go and Rust any more.
- **Two systems are the same where it counts only rarely.** Of the 51 flaws of openssh that are read, 2 have the same code on the whole way in two of the four systems. So a flaw is read once, with every difference in front of the reader, and not once for a group.
- **The version data of Ubuntu was a week old, and that was much.** 50 of 51 flaws of openssh stand in the records of Ubuntu of 1 January as open or not looked at yet, in both releases, and in none of 25 December. They are in the packets now.

## 4. What nobody has tried

- No reader has judged a whole packet. How often two readers differ here, and how often both are wrong, comes out with the first ones.
- rsyslog, dnsmasq, avahi and mariadb have no known answers. Ten for each have to be proven on the package first.
- Whether a guessed repair is the right one was looked at by title for 14 flaws of rsyslog alone.
- Most conditions were proven on Debian 13. For the other systems none is, so none of their answers can say more than "Only if", also after a clean lot.
