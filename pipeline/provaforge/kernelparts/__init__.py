"""python -m provaforge.kernelparts: which part of the Linux kernel a flaw is in.

A kernel has thousands of flaws, and most of them are in parts that a machine
does not have or has not loaded. The kernel developers name the source files of
each of their CVE records. The build rules of the kernel say which part a file
becomes, and under which settings. This package joins the two into one small file
of the content, kernel.jsonl.gz (docs/SPEC.md section 7.5). The scanner asks the
machine which parts it has and which are loaded, and never the other way round:
nothing here says that a machine does not have a flaw.

    kbuild      reads the build rules of a source tree without running them
    tree        reads a source tree from the stream of its archive, and keeps the
                build rules and the include lines, some 3 MB of 1.5 GB
    records     the records of the kernel developers: CVE to source files
    parts       brings both together for each tree
    builds      the real builds of the distributions, to check the rules against
    write       the bundle file, its check, and the summary
"""
