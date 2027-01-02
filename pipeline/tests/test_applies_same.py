"""The next build of the kernel: what code can show about a flaw, and what it may never carry."""

from __future__ import annotations

import hashlib
import re
import textwrap

import pytest

from provaforge.applies import carry, ccode, debian, places, repair, same
from provaforge.applies.debian import Source, read_settings
from provaforge.util import parse_json

# --- a file taken apart -------------------------------------------------------------------

FILE = """
/* static int not_code(void) { */
#include <linux/kernel.h>
#include "own.h"
#define LIMIT 4 /* a comment
 over two lines */ + 1
#define foo_name(x) foo_ ## x

static DEFINE_MUTEX(big_lock);
static int counter, other[LIMIT] __read_mostly = { 1, 2 };

struct thing {
	int a;	/* { */
	char *text;
};

enum { FIRST, SECOND = 2 };

static bool may_use(struct thing *t)
{
	return t->a == '{' && capable(CAP_NET_ADMIN);
}

static __printf(2, 3) void say(struct thing *t, const char *text, ...)
{
#ifdef CONFIG_LOUD
	if (t) {
#else
	if (!t) {
#endif
		pr_info("} %s", text);
	}
}

static long
thing_ioctl(struct file *file, unsigned int cmd)
{
	struct thing *t = file->private_data;

	if (!may_use(t))
		return -EPERM;
	return thing_do(t);
}

static int state_show(struct seq_file *m, void *v)
{
	return counter;
}
DEFINE_SHOW_ATTRIBUTE(state);

static const struct file_operations thing_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = thing_ioctl,
};

#if defined(CONFIG_A)
SYSCALL_DEFINE2(thing, int, a,
		int, b)
#else
SYSCALL_DEFINE1(thing, int, a)
#endif
{
	return 0;
}

#if 0
this is { no code
#endif

static int __init thing_init(void)
{
	debugfs_create_file("state", 0444, NULL, NULL, &state_fops);
	return register_it(&thing_fops);
}
module_init(thing_init)
MODULE_LICENSE("GPL");
"""


def names(kind):
    return [sorted(p.names) for p in ccode.read(FILE) if p.kind == kind]


def test_a_file_is_taken_apart():
    assert names("function") == [["may_use"], ["say"], ["thing_ioctl"], ["state_show"], ["sys_thing", "thing"], ["thing_init"]]
    assert names("macro") == [["LIMIT"], ["foo_name"]]
    assert names("data") == [["counter", "other"], ["thing_fops"]]
    assert names("type") == [["thing"], ["FIRST", "SECOND"]]
    assert ["big_lock"] in names("call") and ["state"] in names("call") and ["thing_init"] in names("call")
    pieces = {name: p for p in ccode.read(FILE) for name in p.names if p.kind != "call"}
    assert pieces["may_use"].static and pieces["thing_init"].once and not pieces["thing_ioctl"].once
    assert FILE.splitlines()[pieces["thing_ioctl"].first - 1] == "static long" and FILE.splitlines()[pieces["thing_ioctl"].last - 1] == "}"
    assert "over two lines" not in pieces["LIMIT"].text and "+ 1" in pieces["LIMIT"].text


@pytest.mark.parametrize("broken", ["int a(void)\n{\n", "}\n", "#endif\n", "#else\n", "int a(void)\n{\n\tif (x) )\n}\n"])
def test_what_cannot_be_taken_apart_is_not_guessed(broken):
    with pytest.raises(ccode.Unreadable):
        ccode.read(broken)


def test_comments_and_room_are_no_change_and_everything_else_is():
    base = "static int a(void)\n{\n\treturn 1; /* one */\n}\n"
    assert ccode.Code(base).texts() == ccode.Code("static int a(void)\n{\n\n    return 1; // another\n}\n").texts()
    for other in (base.replace("1", "2"), f"#ifdef CONFIG_X\n{base}#endif\n", base.replace("static ", "")):
        assert ccode.Code(base).texts() != ccode.Code(other).texts()


# --- the repair ------------------------------------------------------------------------------

DIFF = """\
diff --git a/net/a.c b/net/a.c
index 1..2 100644
--- a/net/a.c
+++ b/net/a.c
@@ -1,6 +1,7 @@
 #include <linux/kernel.h>
+#include <linux/slab.h>
 
@@ -10,9 +11,16 @@ static int before(int a)
 	return a;
 }
 
+static int helper(void)
+{
+	return 1;
+}
+
 static long
 flawed(struct file *file)
 {
-	use(file);
+	if (helper())
+		use(file);
 out:
 	return 0;
@@ -40,7 +48,7 @@ static int second(int a)
 	int b;
 
-	b = a;
+	b = a + 1;
 	return b;
 }
@@ -60,5 +68,5 @@ static int third(int a)
 }
 
-static void named(int a)
+static void named(int a, int b)
 {
diff --git a/net/a.h b/net/a.h
--- a/net/a.h
+++ b/net/a.h
@@ -5,3 +5,3 @@ struct a_state {
-void named(int a);
+void named(int a, int b);
diff --git a/net/new.c b/net/new.c
new file mode 100644
--- /dev/null
+++ b/net/new.c
@@ -0,0 +1,2 @@
+static int fresh(void)
+{
"""


def test_the_places_of_a_repair():
    found = repair.touched(DIFF)
    assert found["net/a.c"].names == {"flawed", "second", "named"}
    assert found["net/a.c"].new == {"helper"} and not found["net/a.c"].unsure
    assert found["net/a.h"].names == set() and found["net/a.h"].said
    assert found["net/new.c"].is_new


def places_of(diff, tree):
    """What places writes down for a repair in a source."""
    def code(path):
        return ccode.Code(tree[path])

    found = repair.touched(diff)
    names = places.wanted_names([found], tree.__contains__)
    defines = {name: {path for path, text in tree.items() if name in text} for name in names}
    return places.make(found, code, tree.get, defines)


def test_a_file_with_another_name_needs_the_same_lines():
    """fs/ntfs3 has a function ntfs_put_super like fs/ntfs, and another driver behind it."""
    diff = ("diff --git a/fs/ntfs/super.c b/fs/ntfs/super.c\n--- a/fs/ntfs/super.c\n+++ b/fs/ntfs/super.c\n@@ -9,6 +9,5 @@ static void ntfs_put_super(struct super_block *sb)\n"
            " \tstruct ntfs_volume *vol = NTFS_SB(sb);\n \n-\tntfs_commit_inode(vol->vol_ino);\n+\tntfs_commit(vol);\n \tiput(vol->vol_ino);\n }\n")
    own = "static void ntfs_put_super(struct super_block *sb)\n{\n\tstruct ntfs_volume *vol = NTFS_SB(sb);\n\n\tntfs_commit_inode(vol->vol_ino);\n\tiput(vol->vol_ino);\n}\n"
    stranger = "static void ntfs_put_super(struct super_block *sb)\n{\n\tstruct ntfs_sb_info *sbi = sb->s_fs_info;\n\n\tntfs_set_state(sbi, NTFS_DIRTY_CLEAR);\n\tput_ntfs(sbi);\n}\n"
    assert places_of(diff, {"fs/ntfs/super.c": own}) == ({"fs/ntfs/super.c": ["ntfs_put_super"]}, [], {})
    assert places_of(diff, {"fs/old/super.c": own}) == ({"fs/old/super.c": ["ntfs_put_super"]}, [], {"fs/ntfs/super.c": "fs/old/super.c"})
    assert places_of(diff, {"fs/ntfs3/super.c": stranger}) == ({}, ["fs/ntfs/super.c"], {})
    assert places_of(diff, {}) == ({}, ["fs/ntfs/super.c"], {})


def test_the_files_of_the_change_that_brings_a_flaw_in():
    one = "diff --git a/fs/a.c b/fs/a.c\n--- a/fs/a.c\n+++ b/fs/a.c\n@@ -1 +1 @@\n-a\n+b\ndiff --git a/MAINTAINERS b/MAINTAINERS\ndiff --git a/tools/a.c b/tools/a.c\ndiff --git a/fs/Kconfig b/fs/Kconfig\n"
    assert places.brought_by([one, "diff --git a/fs/b/Makefile b/fs/b/Makefile\nnew file mode 100644\n"]) == ["fs/Kconfig", "fs/a.c", "fs/b/Makefile"]


def test_a_macro_is_not_the_function_in_front_of_it():
    inside = "diff --git a/a.h b/a.h\n--- a/a.h\n+++ b/a.h\n@@ -9,4 +9,4 @@ static inline int before(void)\n \tint x;\t\\\n-\tx = 1;\t\\\n+\tx = 2;\t\\\n \tx; })\n"
    assert repair.touched(inside)["a.h"].unsure
    begun = inside.replace(" \tint x;", " #define one()\t({\t\\\n \tint x;")
    assert repair.touched(begun)["a.h"].names == {"one"} and not repair.touched(begun)["a.h"].unsure


# --- two builds -------------------------------------------------------------------------------

CODE = textwrap.dedent("""\
    static bool may_use(struct thing *t)
    {
    	return capable(CAP_NET_ADMIN);
    }

    static int flawed(struct thing *t)
    {
    	return t->a;
    }

    static int thing_open(struct inode *inode, struct file *file)
    {
    	return 0;
    }

    static long thing_ioctl(struct file *file, unsigned int cmd)
    {
    	if (!may_use(file->private_data))
    		return -EPERM;
    	return flawed(file->private_data);
    }

    int thing_start(struct thing *t)
    {
    	return flawed(t) + from_core(t);
    }

    static const struct file_operations thing_fops = {
    	.open = thing_open,
    	.unlocked_ioctl = thing_ioctl,
    };

    static int alone(int a)
    {
    	return a;
    }

    static const struct other_ops alone_ops = {
    	.get = alone,
    };

    static int __init thing_init(void)
    {
    	other_register(&alone_ops);
    	return thing_register(&thing_fops);
    }
    module_init(thing_init);
    """)
TREE = {
    "Makefile": "VERSION = 6\nPATCHLEVEL = 12\nSUBLEVEL = 1\nobj-y += net/\n",
    "net/Makefile": "obj-$(CONFIG_THING) += thing.o\n",
    "net/thing.c": CODE,
    "net/user.c": "int other_user(int a)\n{\n\treturn a;\n}\n",
    "net/core.c": "int from_core(struct thing *t)\n{\n\treturn 1;\n}\n\nint elsewhere(void)\n{\n\treturn 1;\n}\n",
    "kernel/gate.c": "int sysctl_gate = 1;\n\nint ask_gate(void)\n{\n\treturn sysctl_gate;\n}\n\nint not_the_gate(void)\n{\n\treturn 1;\n}\n",
}
GATES = {"gates": {"the-gate": {"files": {"kernel/gate.c": ["sysctl_gate", "ask_gate"]}}, "a-card": {"files": {}}, "no-ciphers": {"files": {}, "without": {"net/user.c": ["tlsdev_ops"]}}}}
PLACE = same.Place("0" * 40, {"net/thing.c": ["flawed"]})
CONDITIONS = {
    "the-gate": {"shape": "kernel-setting", "fact": {"fact": "sysctl", "key": "kernel.gate"}, "shut": ["1"]},
    "a-card": {"shape": "device", "fact": {"fact": "devices", "name": "wifi"}, "shut": ["none"]},
    "no-ciphers": {"shape": "device", "fact": {"fact": "net_setup", "name": "card-that-decrypts"}, "shut": ["none"]},
    "nobody-wrote-it-down": {"shape": "device", "fact": {"fact": "devices", "name": "sound"}, "shut": ["none"]},
    "the-part": {"shape": "device", "fact": {"fact": "kernel_part"}, "shut": ["waits for a device", "not in this build"]},
    "built": {"shape": "kernel-part", "fact": {"fact": "kernel_part"}, "shut": ["not in this build"]},
    "thing-option": {"shape": "kernel-part", "fact": {"fact": "kernel_config", "name": "THING"}, "shut": ["not set"]},
    "inner-option": {"shape": "kernel-part", "fact": {"fact": "kernel_config", "name": "INNER"}, "shut": ["not set"]},
    "another-processor": {"shape": "kernel-part", "fact": {"fact": "kernel_config", "name": "X86"}, "shut": ["y"]},
    "in-the-source": {"shape": "build-part", "fact": {"fact": "build"}, "shut": ["read"]},
    "somebody": {"shape": "person"},
    "unread": {"shape": "not-read-yet"},
}
RULES = {"2099-0001": {"6.12": [{"needs": ["NET", "THING"], "part": "thing"}]}}


def source(version, tree, settings=None, taken_in=()):
    return Source(version, {p: hashlib.sha256(t.encode()).hexdigest() for p, t in tree.items()}, {p: t.encode() for p, t in tree.items()}, {"THING": "m", **(settings or {})}, frozenset(taken_in))


def shown(takes, change=None, *, place=PLACE, tree=TREE, settings=None, gates=GATES, taken_in=(), rules=RULES):
    """What is in the way of carrying one flaw when some files are others. A file with None is gone."""
    new = {p: t for p, t in {**tree, **(change or {})}.items() if t is not None}
    both = same.Compared(source("6.12.1-1", tree, taken_in=taken_in), source("6.12.2-1", new, settings, taken_in), gates=gates, rules=rules)
    return both.shows("2099-0001", takes, CONDITIONS, place).why


def swap(path, old, new):
    assert old in TREE[path]
    return {path: TREE[path].replace(old, new)}


def test_the_same_source_carries_everything():
    for name in CONDITIONS.keys() - {"nobody-wrote-it-down", "inner-option", "another-processor", "in-the-source"}:
        assert shown([name]) == [], name


@pytest.mark.parametrize(("what", "change"), [
    ("the flaw itself", swap("net/thing.c", "return t->a;", "return t->a + 1;")),
    ("the function that asks for the right", swap("net/thing.c", "capable(CAP_NET_ADMIN)", "true")),
    ("its caller", swap("net/thing.c", "\tif (!may_use(file->private_data))\n\t\treturn -EPERM;\n", "")),
    ("a function in the same table: open can be the one that says no", swap("net/thing.c", "{\n\treturn 0;", "{\n\treturn 1;")),
    ("the table", swap("net/thing.c", "\t.open = thing_open,\n", "")),
    ("what registers the table", swap("net/thing.c", "return thing_register(", "return thing_register_for_all(")),
    ("somebody new in the file", {"net/thing.c": CODE + "\nint another_way(struct thing *t)\n{\n\treturn flawed(t);\n}\n"}),
    ("somebody in another file calls it now", swap("net/user.c", "return a;", "return thing_start(NULL);")),
    ("it is given away for others", {"net/new.c": "EXPORT_SYMBOL_GPL(thing_start);\n"}),
    ("a function of another file that its caller needs", swap("net/core.c", "*t)\n{\n\treturn 1;", "*t)\n{\n\treturn 2;")),
    ("the gate", swap("kernel/gate.c", "return sysctl_gate;", "return 0;")),
    ("the value of the gate", swap("kernel/gate.c", "sysctl_gate = 1", "sysctl_gate = 0")),
    ("the gate is in another file", {"kernel/gate.c": None, "kernel/door.c": TREE["kernel/gate.c"]}),
    ("the file of the flaw is gone", {"net/thing.c": None}),
    ("the file cannot be read any more", {"net/thing.c": CODE + "}\n"}),
    ("somebody else writes the value of the gate now", swap("net/user.c", "return a;", "return sysctl_gate = a;")),
    ("a new system call", {"arch/x86/entry/syscalls/syscall_64.tbl": "470 common thing_start thing_start\n"}),
    ("another file that nobody can read names it", {"net/odd.c": "}} thing_start ((\n"}),
])
def test_what_is_in_the_way_of_a_setting(what, change):
    assert shown(["the-gate"], change), what


@pytest.mark.parametrize(("what", "change"), [
    ("a function that has nothing to do with it", swap("net/thing.c", "return a;", "return a + 1;")),
    ("a comment in the flaw", swap("net/thing.c", "return t->a;", "return t->a; /* one */")),
    ("another function beside the gate", swap("kernel/gate.c", "not_the_gate(void)\n{\n\treturn 1;", "not_the_gate(void)\n{\n\treturn 2;")),
    ("another function of a file that it calls", swap("net/core.c", "elsewhere(void)\n{\n\treturn 1;", "elsewhere(void)\n{\n\treturn 2;")),
    ("a file that has nothing to do with it", {"net/new.c": "int new(void)\n{\n\treturn 1;\n}\n"}),
    ("the number of the version", swap("Makefile", "SUBLEVEL = 1", "SUBLEVEL = 2")),
    ("the build rules, which say nothing about a setting", swap("net/Makefile", "obj-", "# a\nobj-")),
    ("a static function with the same name in another file", {"net/new.c": "static int flawed(int b)\n{\n\treturn b;\n}\n"}),
])
def test_what_is_not_in_the_way_of_a_setting(what, change):
    assert shown(["the-gate"], change) == [], what


def test_an_unknown_place_needs_the_same_file_and_nobody_new():
    unknown = same.Place("0" * 40, {"net/thing.c": None})
    lost = same.Place("0" * 40, {"net/thing.c": ["flawed", "not_in_this_build"]})
    harmless = swap("net/thing.c", "return a;", "return a + 1;")
    for place in (unknown, lost):
        assert shown(["the-gate"], place=place) == []
        assert shown(["the-gate"], harmless, place=place)
        assert shown(["the-gate"], swap("net/user.c", "return a;", "return thing_start(NULL);"), place=place)
    assert shown(["the-gate"], place=None) == ["no list says in which files the flaw is"]
    newer = same.Place("0" * 40, {}, ("net/newer.c", "tools/newer.c"))
    assert shown(["the-gate"], place=newer) == ["net/newer.c is not in this source, and nobody wrote down in which file the code is"]
    for change in ({"net/newer.c": "int a;\n"}, {"drivers/newer.c": "int a;\n"}):  # its code has to be read now
        assert "was not in the source before" in shown(["the-gate"], change, place=newer)[0]


def test_a_file_whose_code_was_found_in_another_one_comes():
    place = same.Place("0" * 40, {"net/thing.c": ["flawed"]}, instead={"net/newer.c": "net/thing.c"}, came_with=())
    for name in ("the-gate", "the-part", "thing-option", "in-the-source"):
        assert shown([name], place=place) == [], name
        assert shown([name], {"net/newer.c": "int a;\n"}, place=place), name


def test_a_file_that_another_one_takes_in_has_no_secrets():
    change = swap("net/user.c", "return a;", "return flawed(NULL);")
    assert shown(["the-gate"], change) == []  # a static name of another file cannot be reached
    assert shown(["the-gate"], change, taken_in=["thing.c"])


def test_settings_of_the_build():
    inner = {**TREE, "net/thing.c": CODE.replace("\treturn t->a;", "#ifdef CONFIG_INNER\n\treturn 1;\n#endif\n\treturn t->a;")}
    assert shown(["the-gate"], tree=inner) == []
    assert shown(["the-gate"], tree=inner, settings={"INNER": "y"})
    assert shown(["the-gate"], tree=inner, settings={"ANOTHER": "y"}) == []
    both = same.Compared(source("6.12.1-1", TREE), source("6.12.2-1", TREE), gates=GATES, rules=RULES)
    both.options = None  # the settings of one build could not be read
    assert both.shows("2099-0001", ["the-gate"], CONDITIONS, PLACE).why
    assert read_settings("CONFIG_A=y\n") is None  # cut off


def test_a_gate_that_nobody_wrote_down_or_that_was_read_again():
    assert shown(["nobody-wrote-it-down"])
    changed = swap("kernel/gate.c", "return sysctl_gate;", "return !sysctl_gate;")
    again = {"gates": {**GATES["gates"], "the-gate": {**GATES["gates"]["the-gate"], "read_again": ["6.12.2-1"]}}}
    assert shown(["the-gate"], changed) and shown(["the-gate"], changed, gates=again) == []
    wrong = {"gates": {"the-gate": {"files": {"kernel/gate.c": ["renamed"]}}}}
    assert shown(["the-gate"], gates=wrong)
    assert shown(["no-ciphers"]) == []
    assert shown(["no-ciphers"], swap("net/user.c", "return a;", "dev->tlsdev_ops = a; return a;"))


def test_who_goes_around_a_gate():
    """make_it hands out what the gate is about, and asks nobody. Whoever calls it is the gate."""
    gate = {"files": {"kernel/gate.c": ["sysctl_gate", "ask_gate", "door@ask_gate"]}, "gives": ["make_it"]}
    tree = {**TREE, "kernel/gate.c": TREE["kernel/gate.c"] + "int make_it(void)\n{\n\treturn 1;\n}\n\nint door(void)\n{\n\tif (!ask_gate())\n\t\treturn -EPERM;\n\treturn make_it();\n}\n"}
    gates = {"gates": {"the-gate": gate}}
    assert shown(["the-gate"], tree=tree, gates=gates) == []
    around = {"net/user.c": TREE["net/user.c"].replace("return a;", "return make_it();")}
    assert shown(["the-gate"], around, tree=tree, gates={"gates": {"the-gate": {**gate, "gives": []}}}) == []
    assert shown(["the-gate"], around, tree=tree, gates=gates) == ["net/user.c: other_user changed, and it has to do with make_it, which is behind the gate of the-gate"]
    # In the file of the gate too, when it is none of its pieces. What comes after the question of a listed one has passed.
    assert shown(["the-gate"], {"kernel/gate.c": tree["kernel/gate.c"] + "int beside(void)\n{\n\treturn make_it();\n}\n"}, tree=tree, gates=gates)
    assert shown(["the-gate"], {"kernel/gate.c": tree["kernel/gate.c"].replace("return make_it();", "a = 1;\n\treturn make_it();")}, tree=tree, gates=gates) == []
    # A name with a mistake in it would be asked for and never found.
    assert shown(["the-gate"], tree=tree, gates={"gates": {"the-gate": {**gate, "gives": ["mkae_it"]}}})


def test_one_of_several_conditions_needs_all_of_them():
    changed = swap("kernel/gate.c", "return sysctl_gate;", "return 0;")
    assert shown([["a-card", "the-gate"]], changed) and shown(["a-card"], changed) == []


@pytest.mark.parametrize(("what", "change", "stops"), [
    ("the flaw has other code: the part is the same", swap("net/thing.c", "return t->a;", "return t->a + 1;"), False),
    ("somebody new calls it: that code is in the kernel, and this is in its part", swap("net/user.c", "return a;", "return thing_start(NULL);"), False),
    ("the build rules beside it", swap("net/Makefile", "obj-$(CONFIG_THING)", "obj-y"), True),
    ("the build rules above it", swap("Makefile", "obj-y += net/", "obj-y += net/ net/thing.o"), True),
    ("the file is gone", {"net/thing.c": None}, True),
])
def test_the_part_of_the_kernel(what, change, stops):
    for name in ("the-part", "built", "thing-option"):
        assert bool(shown([name], change)) is stops, (what, name)


@pytest.mark.parametrize(("what", "change"), [
    ("the function goes into a file of the kernel itself", {"net/thing.c": CODE.replace("static int flawed(struct thing *t)\n{\n\treturn t->a;\n}\n", ""), "net/core.c": TREE["net/core.c"] + "int flawed(struct thing *t)\n{\n\treturn t->a;\n}\n"}),
    ("another file has the function too now", {"net/core.c": TREE["net/core.c"] + "static int flawed(struct thing *t)\n{\n\treturn t->a;\n}\n"}),
    ("another file with code takes the whole file in", {"net/user.c": '#include "thing.c"\n' + TREE["net/user.c"]}),
    ("a build rule of another directory names its object", {"kernel/Makefile": "obj-y += gate.o ../net/thing.o\n"}),
    ("a build rule of another directory names its directory", {"kernel/Makefile": "obj-y += gate.o ../net/\n"}),
    ("a build rule with a variable names an object like it", {"kernel/Makefile": "obj-y += gate.o $(srctree)/net/thing.o\n"}),
    ("the file cannot be taken apart any more, so the function can be anywhere", {"net/thing.c": CODE + "}\n"}),
])
def test_code_that_leaves_its_part(what, change):
    tree = {**TREE, "kernel/Makefile": "obj-y += gate.o\n"}
    for name in ("the-part", "built", "thing-option"):
        assert shown([name], change, tree=tree), (what, name)
        assert shown([name], {"kernel/Makefile": "obj-y += gate.o other.o ../arch/thing.o\n"}, tree=tree) == [], "another file with its name"


def test_build_rules_that_say_the_same():
    """A comment, a word for the compiler, the number of the version, and the rules for another processor put no file into this kernel."""
    both = lambda tree, change: same.Compared(source("6.12.1-1", tree), source("6.12.2-1", {**tree, **change}), gates=GATES, rules=RULES).changed_rules()  # noqa: E731
    tree = {**TREE, "arch/arm64/Makefile": "obj-y += a.o\n"}
    same_ = {"Makefile": TREE["Makefile"].replace("SUBLEVEL = 1", "SUBLEVEL = 2"), "arch/arm64/Makefile": "obj-y += b.o\n", "net/Makefile": "# more\nCFLAGS_thing.o += -Wno-a \\\n\t-Wno-b\n" + TREE["net/Makefile"]}
    assert both(tree, same_) == [] and shown(["the-part", "built", "thing-option"], same_, tree=tree) == []
    for path, text in {"net/Makefile": "obj-y += thing.o\n", "Makefile": TREE["Makefile"] + "obj-y += lib/\n", "lib/Makefile": "obj-y += a.o\n", "net/Kbuild": "obj-y += thing.o\n"}.items():
        assert both(tree, {**same_, path: text}) == [path]


def test_nobody_knows_the_function_and_one_of_the_file_is_gone():
    unknown = same.Place("0" * 40, {"net/thing.c": None})
    assert shown(["the-part"], swap("net/thing.c", "return t->a;", "return t->a + 1;"), place=unknown) == []
    assert shown(["the-part"], {"net/thing.c": CODE.replace("static int flawed(struct thing *t)\n{\n\treturn t->a;\n}\n", "")}, place=unknown)


@pytest.mark.parametrize("asks", ['request_module("net-thing-%d", a); return a;', "if (a && symbol_request(thing_start)) return 1; return a;", "return dvb_attach(thing_start, a);"])
def test_a_new_way_to_ask_for_a_part(asks):
    asks = swap("net/user.c", "return a;", asks)
    assert shown(["the-part"], asks)
    assert shown(["built"], asks) == []  # what is not built is not loaded, whoever asks
    header = {**TREE, "net/thing.h": "static inline int flawed_too(void)\n{\n\treturn 1;\n}\n"}
    place = same.Place("0" * 40, {"net/thing.h": ["flawed_too"]})
    assert shown(["the-part"], tree=header, place=place) == []
    assert shown(["the-part"], {"net/user.c": '#include "thing.h"\n' + TREE["net/user.c"]}, tree=header, place=place)


def test_an_option_inside_of_a_file():
    # No build rule of the flaw wants INNER, so the code of the flaw itself has to be the same.
    assert shown(["inner-option"]) == []
    assert shown(["inner-option"], swap("net/thing.c", "return a;", "return a + 1;")) == []
    assert shown(["inner-option"], swap("net/thing.c", "return t->a;", "return t->a + 1;"))
    # The question for INNER stands in a caller far away, and goes away there.
    far = {**TREE, "net/core.c": TREE["net/core.c"].replace("elsewhere(void)\n{\n", "elsewhere(void)\n{\n\tif (!IS_ENABLED(CONFIG_INNER))\n\t\treturn 0;\n")}
    assert shown(["inner-option"], tree=far) == []
    assert shown(["inner-option"], {"net/core.c": TREE["net/core.c"]}, tree=far) == ["net/core.c: elsewhere changed, and it asks for CONFIG_INNER"]
    other = same.Place("0" * 40, {"arch/s390/a.c": ["b"]})
    assert shown(["another-processor"], {"arch/s390/a.c": "int b;\n"}, tree={**TREE, "arch/s390/a.c": "int c;\n"}, place=other) == []
    assert shown(["another-processor"], swap("net/thing.c", "return t->a;", "return t->a + 1;"))


NEW_FUNCTION = "int brand_new(void)\n{\n\treturn 1;\n}\n"


def test_code_that_is_not_in_the_source():
    absent = same.Place("0" * 40, {}, ("net/newer.c",), came_with=("net/newer.c",))
    assert shown(["in-the-source"], place=absent) == []
    assert shown(["in-the-source"], {"net/newer.c": "int a;\n"}, place=absent)
    assert shown(["in-the-source"], {"drivers/newer.c": "int a;\n"}, place=absent)  # the code can come in another folder
    function = same.Place("0" * 40, {"net/thing.c": ["brand_new"]}, came_with=("net/core.c",))
    assert shown(["in-the-source"], swap("net/thing.c", "return a;", "return a + 1;"), place=function) == []
    assert shown(["in-the-source"], {"net/thing.c": CODE + NEW_FUNCTION}, place=function)


def test_what_brings_a_flaw_in_can_stand_in_another_file():
    """The function of the repair is there for long, and is no flaw until somebody takes over a change of another file."""
    place = same.Place("0" * 40, {"net/thing.c": ["flawed"]}, came_with=("net/core.c", "net/Makefile.new", "net/late.c"))
    assert shown(["in-the-source"], place=place) == []
    why = shown(["in-the-source"], swap("net/core.c", "elsewhere(void)\n{\n\treturn 1;", "elsewhere(void)\n{\n\treturn 2;"), place=place)
    assert why == ["net/core.c changed, and the flaw came in with a change of this file"]
    for change in ({"net/late.c": "int a;\n"}, {"drivers/late.c": "int a;\n"}, {"net/Makefile.new": "obj-y += a.o\n"}):
        assert shown(["in-the-source"], change, place=place), change
    assert shown(["in-the-source"], {"net/new/Makefile.new": "obj-y += a.o\n"}, place=place) == [], "every directory has a file with build rules"
    # What leads to the function and what it uses counts as for every other flaw.
    assert shown(["in-the-source"], swap("net/user.c", "return a;", "return thing_start(NULL);"), place=place)
    # Nobody knows what brings it in, so nobody can say that it did not come.
    assert shown(["in-the-source"], place=same.Place("0" * 40, {"net/thing.c": ["brand_new"]})) == ["nobody wrote down with which change the flaw came in"]


TORN = "{\n\t{ 1, 2 },\n/* for the next one, if there is any */\n#define USED_BY_ALL(x) from_core(x)\n"


def test_a_file_that_cannot_be_taken_apart_counts_for_what_it_can_define():
    """A table that is taken in by another file has open brackets. Every one of its words counted, and so did "if": one such file stood in
    the way of 299 of 597 flaws of a kernel of Ubuntu."""
    with pytest.raises(ccode.Unreadable):
        ccode.Code(TORN)
    tree = {**TREE, "sound/table.h": TORN}
    for what, text, holds in (
        ("another number", TORN.replace("1, 2", "1, 3"), True),
        ("words in a remark, and a call inside of it", TORN + "\t{ from_core(1) },\n", True),
        ("a macro with the name of what the way calls", TORN + "#define from_core(x) 0\n", False),
        ("a function", TORN + "int from_core(struct thing *t)\n{\n\treturn 0;\n}\n", False),
        ("a function whose type stands on the line before", TORN + "int\nfrom_core(struct thing *t)\n{\n\treturn 0;\n}\n", False),
        ("a function that does not begin at the left edge", TORN + "  int from_core(struct thing *t) {\n\treturn 0;\n}\n", False),
        ("somebody who names what leads to the flaw", TORN + "\t{ thing_start },\n", False),
    ):
        assert (shown(["the-gate"], {"sound/table.h": text}, tree=tree) == []) is holds, what
    assert {"if", "for", "sizeof"}.isdisjoint(ccode.may_make(TORN) | ccode.words_of(TORN)) and "if" not in ccode.Code("int a(int b)\n{\n\tif (b)\n\t\treturn c(b);\n}\n").pieces[0].calls


def test_a_header_for_programs_outside_of_the_kernel_is_taken_apart():
    """Half of what the kernel gives to programs has extern "C" for another language, with one bracket in each of two places."""
    text = "#ifdef __cplusplus\nextern \"C\" {\n#endif\nstruct asked {\n\tint a;\n};\n#ifdef __cplusplus\n}\n#endif\n"
    assert [sorted(piece.names) for piece in ccode.read(text)] == [["asked"]]


def test_a_function_with_a_body_in_each_branch():
    text = "static bool ask(struct thing *t)\n#ifdef CONFIG_LOUD\n{\n\treturn one(t);\n}\n#else\n{\n\treturn two(t);\n}\n#endif\n\nint after(void)\n{\n\treturn 1;\n}\n"
    pieces = ccode.read(text)
    assert [sorted(piece.names) for piece in pieces] == [["ask"], ["after"]] and {"one", "two"} <= pieces[0].calls and (pieces[0].first, pieces[0].last) == (1, 9)
    assert ccode.Code(text).texts() != ccode.Code(text.replace("two", "three")).texts()
    with pytest.raises(ccode.Unreadable, match="without a name"):
        ccode.read("int a(void)\n{\n\treturn 1;\n}\n{\n\treturn 2;\n}\n")


def test_code_for_another_processor_leads_nowhere():
    """It names what every file names, and is in no kernel for this processor."""
    other = {"arch/loongarch/kernel/a.c": "int from_core(struct thing *t)\n{\n\treturn thing_start(t) + request_module(\"thing\");\n}\n"}
    for name in ("the-gate", "the-part"):
        assert shown([name], other) == [], name
        assert shown([name], {path.replace("loongarch", "x86"): text for path, text in other.items()}), name
    # A flaw that has a file there has to be looked at there.
    tree = {**TREE, "arch/arm64/a.c": "int mine(void)\n{\n\treturn 1;\n}\n"}
    place = same.Place("0" * 40, {"net/thing.c": ["flawed"], "arch/arm64/a.c": ["mine"]})
    assert shown(["the-gate"], tree=tree, place=place) == []
    assert shown(["the-gate"], {"arch/arm64/a.c": tree["arch/arm64/a.c"].replace("1", "2")}, tree=tree, place=place) == ["arch/arm64/a.c: mine changed"]


@pytest.mark.parametrize(("line", "holds"), [
    ("RUSTC_FLAGS_CFI   := -Zsanitizer=kcfi -Zmerge-functions=disabled", True), ("KBUILD_RUSTFLAGS += -x", True), ("CFLAGS_thing.o := -O1", True), ("# obj-y += thing.o", True),
    ("obj-y += drivers/", True), ("obj-y += net/", False), ("obj-y += drivers.o", False), ("ifdef CONFIG_RUST", False), ("FLAGS-y += thing.o", False), ("export CFLAGS_GCOV RUSTC_FLAGS_CFI", True), ("export obj-y", False), ("endif", False), ("else", False),
    ("ifdef CONFIG_RUST\nCFLAGS_GCOV += $(call try-run,\\\n\techo obj-y += a.o)\nelse\nCFLAGS_GCOV := -x\nendif # of it", True), ("ifdef CONFIG_RUST\nobj-y += thing.o\nendif", False), ("ifdef CONFIG_RUST\nthings := a\nendif", False),
])
def test_what_is_no_rule_about_a_file(line, holds):
    """A word for a compiler in the first Makefile made 125 of 157 answers wait for a reader."""
    assert (shown(["the-part"], {"Makefile": TREE["Makefile"] + line + "\n"}) == []) is holds


def test_a_request_for_a_part_that_only_moves():
    """team.c was called team_core.c one build later, and 139 of 325 answers waited for it."""
    asks = 'int team(char *kind)\n{\n\treturn request_module("team-mode-%s", kind);\n}\n'
    tree = {**TREE, "drivers/team.c": asks}
    for what, change, holds in (
        ("the file has another name", {"drivers/team.c": None, "drivers/team_core.c": asks}, True),
        ("the variable has another name", {"drivers/team.c": asks.replace("kind", "mode")}, True),
        ("another text", {"drivers/team.c": asks.replace("team-mode", "team")}, False),
        ("one more", {"drivers/team_core.c": asks}, False),
        ("one more in the same file", {"drivers/team.c": asks + asks.replace("int team(", "int more(")}, False),
        ("a request without a text", {"drivers/team.c": asks.replace('"team-mode-%s", kind', '"%s", kind')}, False),
        ("another way to ask", {"drivers/team.c": asks.replace("request_module", "request_module_nowait")}, False),
        ("a comment names it", {"drivers/more.c": "/* request_module() calls go on\n * with life, (or not); */\nint more;\n"}, True),
        ("a macro makes it", {"drivers/more.c": '#define MORE(x) request_module("more-%s", x);\n'}, False),
        ("a comment in a file that cannot be taken apart", {"drivers/more.c": "/* request_module(a); */\nint more(void)\n{\n"}, False),
    ):
        assert (shown(["the-part"], change, tree=tree) == []) is holds, what
    plain = {**TREE, "drivers/team.c": asks.replace('"team-mode-%s", kind', '"%s", kind')}
    assert shown(["the-part"], {"drivers/team.c": plain["drivers/team.c"].replace("kind", "mode")}, tree=plain), "nobody knows what is in this variable"


def test_a_rule_about_another_directory():
    """ntfs left fs/Makefile in 6.8.0-151, and ten answers about nfsd and ksmbd waited for it."""
    tree = {**TREE, "Makefile": TREE["Makefile"] + "obj-$(CONFIG_OLD) += old/\n"}
    first = TREE["Makefile"]
    for what, rules, holds in (
        ("gone", first, True),
        ("another one came", tree["Makefile"] + "obj-$(CONFIG_MORE)\t+= more/ much-more/ # new\n", True),
        ("its own directory twice", tree["Makefile"] + "obj-$(CONFIG_MORE) += net/\n", False),
        ("its own directory among others", tree["Makefile"] + "obj-$(CONFIG_MORE) += more/ net/\n", False),
        ("its own directory behind a question", tree["Makefile"].replace("obj-y += net/", "obj-$(CONFIG_NET) += net/"), False),
        ("a part made of files below", tree["Makefile"] + "obj-m += big.o\nbig-objs := net/thing.o\n", False),
        ("all of it anew", tree["Makefile"] + "obj-y := more/\n", False),
        ("a name that is made", tree["Makefile"] + "obj-y += $(MORE)/\n", False),
    ):
        assert (shown(["the-part"], {"Makefile": rules}, tree=tree) == []) is holds, what
    beside = {**TREE, "net/Makefile": TREE["net/Makefile"] + "obj-$(CONFIG_OLD) += old/\n"}
    assert shown(["the-part"], {"net/Makefile": TREE["net/Makefile"]}, tree=beside), "the rules beside the file are never looked through"


def test_a_rule_behind_another_question():
    """The line is the same, and the question around it is another one."""
    rules = "ifdef CONFIG_A\nobj-y += other.o\nelse\nobj-y += more.o\nendif\n"
    tree = {**TREE, "Makefile": TREE["Makefile"] + rules}
    for change, holds in ((lambda t: t, True), (lambda t: t.replace("ifdef CONFIG_A", "ifdef  CONFIG_A # as before"), True), (lambda t: t.replace("CONFIG_A", "CONFIG_B"), False), (lambda t: t.replace("else", "else ifdef CONFIG_B"), False),
                          (lambda t: t.replace("else\n", ""), False), (lambda t: t.replace("endif\n", ""), False), (lambda t: t.replace("obj-y += more.o\nendif\n", "endif\nobj-y += more.o\n"), False)):
        new = change(tree["Makefile"]) + "CFLAGS_A := -x\n"
        assert (shown(["the-part"], {"Makefile": new}, tree=tree) == []) is holds, new


def test_a_file_that_nobody_kept_is_no_proof():
    old, new = source("6.12.1-1", TREE), source("6.12.2-1", {**TREE, "net/core.c": TREE["net/core.c"] + "int more;\n"})
    for one in (old, new):
        del one.raw["net/thing.c"]
    assert same.Compared(old, new, gates=GATES, rules=RULES).shows("2099-0001", ["a-card"], CONDITIONS, PLACE).why == ["nobody has looked at net/thing.c"]


def test_one_reading_of_what_everybody_calls():
    """memset has changed, and 38 ways to flaws call it. Somebody looks once whether it asks for anything."""
    change = swap("net/core.c", "from_core(struct thing *t)\n{\n\treturn 1;", "from_core(struct thing *t)\n{\n\treturn 2;")
    assert shown(["the-gate"], change) == ["net/core.c: from_core changed, and the way to the flaw in net/thing.c calls it"]
    for build, what, holds in (("6.12.2-1", "net/core.c: from_core", True), ("6.12.3-1", "net/core.c: from_core", False), ("6.12.2-1", "net/user.c: from_core", False)):
        gates = {**GATES, "looked_at": {build: {what: "It asks for nothing."}}}
        assert (shown(["the-gate"], change, gates=gates) == []) is holds, (build, what)
    # It is about what the way calls, and never about the flaw or its callers.
    gates = {**GATES, "looked_at": {"6.12.2-1": {"net/thing.c: flawed": "x", "net/user.c: thing_start": "x"}}}
    assert shown(["the-gate"], swap("net/thing.c", "return t->a;", "return t->a + 1;"), gates=gates)
    assert shown(["the-gate"], swap("net/user.c", "return a;", "return thing_start(NULL);"), gates=gates)


def test_what_nobody_has_read_says_nothing_that_could_be_wrong():
    assert shown(["unread"], {"net/thing.c": None}, place=None) == []
    assert shown(["somebody"], swap("net/thing.c", "return t->a;", "return t->a + 1;"))


# --- the files that come with the pipeline ---------------------------------------------------------


def test_places_and_gates_fit_the_flaws():
    """Without a place or a gate nothing is carried, and nobody would notice that one is missing."""
    lines = [parse_json(line) for line in (carry.same.DATA / "debian-13.jsonl").read_bytes().splitlines()]
    conditions = {c["condition"]: c for c in lines[1 : 1 + lines[0]["conditions"]]}
    flaws = carry.flaws_of(lines, "linux")
    loaded = carry.load()
    assert not loaded["places"].keys() - flaws.keys()
    for cve, place in loaded["places"].items():
        assert re.fullmatch(r"(?:[0-9a-f]{40})?", place.repair), cve  # "" for a flaw that the kernel developers have never repaired
        for path, pieces in place.files.items():
            assert not path.startswith("/") and ".." not in path and (pieces is None or pieces == sorted(set(pieces))), cve
        assert not place.instead.keys() & {*place.files, *place.missing} and set(place.instead.values()) <= set(place.files), cve
    for cve, line in flaws.items():
        for name in {n for names in line["all"] for n in ([names] if isinstance(names, str) else names)}:
            fact = (conditions[name].get("fact") or {}).get("fact")
            if fact not in (None, "kernel_part", "kernel_config", "build"):
                assert name in loaded["gates"]["gates"], f"write down where the kernel asks for {name}: docs/AUTHORING.md section 9"
            if fact == "build":
                assert loaded["places"][cve].came_with, f"write down which files the change that brought CVE-{cve} in has: docs/AUTHORING.md section 9"
    for name, gate in loaded["gates"]["gates"].items():
        assert conditions[name]["fact"] and gate["asks"] and set(gate) <= {"asks", "files", "gives", "without", "read_again"}, name
    # What was carried is carried for a build that somebody has compared, so the newest one is the same for all of them.
    assert max(carry.known_of(lines, "linux"), key=carry.debian.order) != "6.12.122-1"


def test_the_number_of_the_settings_is_the_one_of_the_scanner():
    """The scanner makes it from /boot/config. TestSettingsDigest in internal/collect has the same text and the same number."""
    text = "#\n# Linux/x86 6.12.122 Kernel Configuration\n#\nCONFIG_CC_VERSION_TEXT=\"gcc (Debian 14.2.0-19) 14.2.0\"\nCONFIG_B=m\n# CONFIG_A is not set\nCONFIG_A1=12\nCONFIG_A=y\n\n# end of it\n"
    assert debian.digest_of(text) == "bccea718fdde280450995c237eebb2237a99418ce80ac8c8870b2c2f98cbf7de"
    assert debian.digest_of(text.replace("CONFIG_B=m", "CONFIG_B=y")) != debian.digest_of(text) == debian.digest_of("CONFIG_A=y\nCONFIG_A1=12\n# CONFIG_A is not set\nCONFIG_B=m\nCONFIG_CC_VERSION_TEXT=\"gcc (Debian 14.2.0-19) 14.2.0\"")
