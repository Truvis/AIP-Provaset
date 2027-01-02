"""The next build of the kernel: what code can show about a flaw, and what it may never carry."""

from __future__ import annotations

import hashlib
import re
import textwrap

import pytest

from provaforge.applies import carry, ccode, repair, same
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
    assert shown(["the-gate"], place=same.Place("0" * 40, {}, ("net/newer.c",)))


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


def test_a_new_way_to_ask_for_a_part():
    asks = swap("net/user.c", "return a;", 'request_module("net-thing-%d", a); return a;')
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
    other = same.Place("0" * 40, {"arch/s390/a.c": ["b"]})
    assert shown(["another-processor"], {"arch/s390/a.c": "int b;\n"}, tree={**TREE, "arch/s390/a.c": "int c;\n"}, place=other) == []
    assert shown(["another-processor"], swap("net/thing.c", "return t->a;", "return t->a + 1;"))


def test_code_that_is_not_in_the_source():
    absent = same.Place("0" * 40, {}, ("net/newer.c",))
    assert shown(["in-the-source"], place=absent) == []
    assert shown(["in-the-source"], {"net/newer.c": "int a;\n"}, place=absent)
    assert shown(["in-the-source"], {"drivers/newer.c": "int a;\n"}, place=absent)  # the code can come in another folder
    function = same.Place("0" * 40, {"net/thing.c": ["brand_new"]})
    assert shown(["in-the-source"], swap("net/thing.c", "return a;", "return a + 1;"), place=function) == []
    assert shown(["in-the-source"], {"net/thing.c": CODE + "int brand_new(void)\n{\n\treturn 1;\n}\n"}, place=function)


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
    for line in flaws.values():
        for name in {n for names in line["all"] for n in ([names] if isinstance(names, str) else names)}:
            fact = (conditions[name].get("fact") or {}).get("fact")
            if fact not in (None, "kernel_part", "kernel_config", "build"):
                assert name in loaded["gates"]["gates"], f"write down where the kernel asks for {name}: docs/AUTHORING.md section 9"
    for name, gate in loaded["gates"]["gates"].items():
        assert conditions[name]["fact"] and gate["asks"] and set(gate) <= {"asks", "files", "without", "read_again"}, name
    # What was carried is carried for a build that somebody has compared, so the newest one is the same for all of them.
    assert max(carry.known_of(lines, "linux"), key=carry.debian.order) != "6.12.122-1"
