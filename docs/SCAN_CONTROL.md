# Scale, care and control

Starting point of the design, 2026-12-25. The product owner asks for four things: hundreds of thousands of checks that run efficiently, scans that cause no load peaks or trouble on systems, a planned answer (with a fallback) for every situation, and as much control and visibility as possible over which function is used on which device, how devices are found and how they are tagged.

## Measured on 2026-12-25

One small Debian 12 container (`--network none`, transport `docker:`), on a build machine with 4 cores that was overloaded (load above 25). Processor time is meaningful, elapsed time is not.

| What | Result |
| --- | --- |
| Version rows, whole data set (about 2.5 million rows, 67 bundles, 9.2 MB packed) | 1.4 s processor time in the scanner, 230 MB memory, 173 findings |
| Load on the scanned machine | 0.36 s processor time, 9 commands |
| 500 detections with a condition (copies of one file of 38 KB with 14 tests) | 5.8 s processor time, 172 MB |
| 4,000 of them | 40.7 s, 1,012 MB |

So rows scale and detections with a condition do not: about 10 ms and 0.24 MB each. 100,000 would need about 17 minutes of processor time and 24 GB in one process. The test used `--content`, which runs the embedded tests on each start. How much `--state` saves by remembering them has to be measured. One large file copied many times is a pessimistic sample.

## Decisions to start from

| # | Subject | Decision |
| --- | --- | --- |
| S1 | A check costs only where it applies | Nothing is loaded, compiled or asked for a machine that cannot have the product. An index by platform, package and product decides first |
| S2 | Data before code | Checks of the same shape (`docs/DETECTION_ENGINE.md` F4) are rows with parameters that share one compiled expression. Tests and proof travel in files of their own and are run when a set is activated, once |
| S3 | Ask once | A fact is collected once per scan, whatever the number of checks that need it. The number of commands on a machine does not grow with the number of checks |
| S4 | Budget per device | Processor time, memory, reads, commands, connections, elapsed time and network rate have a limit per kind of device. The scan slows down, then stops with "not finished", and never pushes on |
| S5 | Spread | Machines on the same host, storage, network or service are not scanned at the same time where that is known. Starts are spread over the window |
| S6 | Fallbacks are a written ladder | Each platform has an ordered list of ways, and each step says what is lost. A fallback never lowers security without a word (no weaker login, no unknown host key, no guessing) and never turns "could not look" into "fine" |
| S7 | One list of situations | Each has: how it is noticed, what the scanner does, what the console says, what a person can do, and a test |
| S8 | Policies | Every function can be switched per organisation, network, tag, kind of device and single device, with safe defaults. The console shows for each device what applies and which rule decided it |
| S9 | Tags | Tags are set by hand, by rule or by discovery, and say who or what set them and why. A rule can be tried before it is used |
| S10 | Stop | One button stops everything at once, for one device, one network or all |
