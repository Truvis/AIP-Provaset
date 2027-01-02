# Trying the conditions of the kernel

A condition may only say "Protected" or "Not in use" when somebody has tried it on the real thing (`docs/AUTHORING.md` section 9): the harmless action that a flaw needs, once with the door open and once with it shut. This does it for the kernel of Debian 13, on a virtual machine with one build of it.

```
lab/conditions/build.sh 6.12.124-1 /tmp/images                      # the guest, about 700 MB
lab/conditions/run.sh /tmp/images base /tmp/answers/base.txt        # one part
lab/conditions/compare.py lab/conditions/results/6.12.122-1 /tmp/answers
```

It needs Docker and the Internet for the packages. With access to `/dev/kvm` a part takes a few minutes, without it up to half an hour. The workflow `lab-conditions` runs all parts side by side on machines of GitHub: push a branch `lab-conditions/<build>`, and download the answers.

| Part | What it tries |
| --- | --- |
| `base` | The machine as it comes: BPF, perf, tracing, disks, devices, servers in the kernel, parts that this build does not have |
| `open` | The doors that root opens, one after the other, and shut again |
| `doors` | Who can have which part loaded, and the settings for own networks, io_uring and MPTCP |
| `knock` | Two accounts ask for everything that the kernel loads by itself |
| `devices`, `usb` | A card that is there, one that is not, and a plug |
| `block`, `block-start` | Lines of `modprobe.d`, the start line, and `kernel.modules_disabled` |
| `bpfroot` | A program of BPF that root has loaded |
| `ways` | The ways that two readers found beside the known ones: FUSE, TLS, IPv6, folders of the host, a VRF, the load balancer |

| Path | What it is |
| --- | --- |
| `guest/ask.py` | One harmless question to the kernel. Every call is one that a normal program makes, with normal values, and is taken back at once |
| `guest/t-*.sh` | The parts |
| `results/<build>/` | What came back. A line `@@` is a state, `A` an answer and who asked, `F` what the machine showed |
| `compare.py` | Every answer that is another one than in an earlier build. A person looks at each |

Who asks: `plain` is an account without any group, `lab` the first account of the installer with its groups, `box` root of a container with the rights that Docker gives, `boxall` root of a privileged one.
