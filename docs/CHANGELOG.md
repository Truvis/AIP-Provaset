# What changes from version to version

## Engine 0.4.0, 26 December 2026

### What changes for you after this update

**Ubuntu machines without a subscription show more findings. These are not new flaws.** Ubuntu gives some fixes to subscribers of Ubuntu Pro and not to everybody. Later, everybody can get another update of the same program, for another flaw. That update has a higher number and does not contain the earlier fix. Provaset compared the numbers and said "not affected". Now it says what is true: the fix is only in Ubuntu Pro. On an Ubuntu 22.04 with every update installed that is up to 129 flaws in 20 packages, and 0 when none of these packages is there. The flaws were on the machine before. Nothing was attacked, and no update went wrong.

You can attach the machine to Ubuntu Pro and update it, move to a newer release, remove the program, or accept the risk with a reason and an end date.

**Other things that look different:**

- **An old kernel after an upgrade,** also from one minor release of Red Hat to the next. Until the machine is started again, the kernel of the older release runs, and it is judged by the data of that release. The number of findings of such a machine can go up or down. The sentence "a kernel with the fix is installed and waits for a restart" stands only where a restart ends the finding.
- **Debian 12 with the kernel 6.12.** Its open flaws are listed now. They were only counted before.
- **More is called "not checked", with the reason:** programs that the new release does not have, such as `php7.4` on Debian 12, programs that are installed as snaps, and the kernel of Alpine.
- **Containers** that were not seen before are counted. A machine with containers never gets the mark of one where nothing is open.
- **"No security fixes for everybody"** stands where "no security fixes" stood. Several distributions go on with fixes for customers.
- **Some findings close** without an update, because better data shows that the installed version has the fix: `tomcat9` and `valkey` on Ubuntu 24.04, `containerd` and `pip` on 22.04.

### Before you update

- **Update the scanner before the content.** Version rows of Ubuntu have the format 1.2, and an engine before 0.4.0 refuses such content. It says so and keeps the content that it has.
- **A console from a development build** of before this version has another database. The program refuses it and says so. Start with a new one.

### For programs that read the reports and the API

- `affected[].installed_is_higher` in the report of a scan: the installed version is above the first one with the fix, and does not have it.
- `kernel.installed`, `kernel.live_patches` and `snaps` in the facts.
- `containers` of a machine is `{"count": 0, "engines": []}` when a scan has looked and found none, and `null` when nobody looked.
- The kinds `newer_version` and `live_patch` of a fix in the API, and five more columns in the table of the coverage report and two in the export of the machines.
