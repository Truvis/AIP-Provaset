# "Does it apply here?" in the product: the result of 2 January 2027

Branch `applies` db84eac0, green on GitHub.

A real virtual machine with Debian 13, 1,191 findings, over SSH:

| | Yes | Not checked | Only if | Protected | Not in use |
| --- | --- | --- | --- | --- | --- |
| Before, root | 0 | 833 | 232 | 0 | 126 |
| With conditions and proofs, root | 106 | 99 | 337 | 68 | 581 |
| Ordinary account | 105 | 147 | 320 | 59 | 560 |

94 conditions are proven in the lab or by the code. All 528 answers "Protected" and "Not in use" of the kernel that have a patch text were held against the functions of the running kernel. 56 of 1,178 first readings were wrong or left a way open and are repaired, 31 of them in BPF.

Not proven, so "Only if" at most: secure boot, RAID, IPsec, Xen, Hyper-V, IPv6 off, three options of ext4, internal-sftp, compression of ssh.

Weak: AlmaLinux 9 was not tried. Only the kernel of Debian 13 for amd64 was read. Each new build of the kernel is unread until `carry` or a reader takes it over. Most flaws behind user namespaces have one reader. HTML reports had no place for the answer.
