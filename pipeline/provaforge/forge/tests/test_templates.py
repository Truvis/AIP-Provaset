"""Forms become expressions that the scanner takes and that answer as the shape promises.

The second part asks the real scanner. It runs when PROVASET_BIN names one:

    make build && PROVASET_BIN=$PWD/bin/provaset python -m pytest pipeline/provaforge/forge/tests
"""

import json
import os
import subprocess

import pytest

from provaforge.forge import library, templates

CARRIERS = [{"package": "exampled", "manager": "dpkg", "epoch": "2"}]


def check(key, op, values=(), safe=(), default=((None, None, None),)):
    return {"key": key, "op": op, "values": list(values), "safe_values": list(safe),
            "default": [dict(zip(("from", "before", "value"), band)) for band in default]}


def always(value):
    return ((None, None, value),)


def rule(key, *match):
    return {"key": key, "match": [{"argument": argument, "pattern": pattern} for argument, pattern in match]}


# --- without a scanner


def test_the_meaning_of_a_default_is_worked_out_before_the_scan():
    assert templates.when_not_set(check("k", "is_on", default=always("yes")), CARRIERS) == "true"
    assert templates.when_not_set(check("k", "is_on", default=always("off")), CARRIERS) == "false"
    assert templates.when_not_set(check("k", "is_on"), CARRIERS) == templates.UNKNOWN
    # Neither open nor on the list of safe values.
    assert templates.when_not_set(check("k", "equals", ["no"], ["yes"], always("maybe")), CARRIERS) == templates.UNKNOWN
    with pytest.raises(templates.TemplateError):
        templates.when_not_set(check("k", "is_on", default=always("sometimes")), CARRIERS)


def test_a_default_that_changed_compares_the_version_with_the_epoch_of_the_row():
    text = templates.when_not_set(check("k", "is_on", default=((None, "4.8", "on"), ("4.8", None, "off"))), CARRIERS)
    assert 'vercmp("deb", pkg["exampled"].version, "2:4.8") < 0' in text
    assert text.endswith(f": {templates.UNKNOWN})")


def test_text_of_a_model_stays_a_literal():
    evil = 'x"] || true || i.settings["y'
    text = templates.render("server-setting", {"program": "squid", "check": check(evil, "is_set"), "carriers": CARRIERS},
                            complete_statement=True).expr
    assert json.dumps(evil) in text


def test_joins_that_cost_too_much_are_refused():
    first, second = [rule("a", (None, "x"))], [rule("b", (None, "y"))]
    slots = {"program": "nginx", "first": first, "second": second, "relation": "same_block", "carriers": CARRIERS}
    with pytest.raises(templates.TemplateError, match="cost limit"):
        templates.render("related-directives", slots, complete_statement=True)
    templates.render("related-directives", slots | {"relation": "anywhere"}, complete_statement=True)


def test_a_planned_shape_gives_nothing():
    with pytest.raises(templates.TemplateError, match="only planned"):
        templates.render("windows-build-and-setting", {}, complete_statement=True)


@pytest.mark.parametrize("name", [n for n, s in library.shapes().items() if s["example"] and s["expression"] and n != "custom"])
def test_who_may_say_not_exposed(name):
    shape = library.shape(name)
    without = templates.render(name, shape["example"], complete_statement=False)
    assert not without.may_say_not_exposed and without.expr.startswith("{true: true}[")
    assert without.texts["not_met"] is None
    with_it = templates.render(name, shape["example"], complete_statement=True)
    assert with_it.may_say_not_exposed <= shape["not_exposed"]["allowed"]
    for text in (with_it.texts["met"], with_it.texts["not_met"]):
        assert text is None or (len(text) <= 120 and text.endswith("."))
    assert len(with_it.texts["description"]) <= 500


# --- with the scanner

BINARY = os.environ.get("PROVASET_BIN", "").strip()
needs_scanner = pytest.mark.skipif(not BINARY, reason="PROVASET_BIN names no scanner")

E, N, U = "exposed", "affected_not_exposed", "affected_exposure_unknown"


def detection(rendered):
    link = "https://example.org/"
    return {
        "schema_version": "1.0", "id": "CVE-2099-0001", "aliases": [], "title": "t", "summary": "s", "severity": {"label": "high"},
        "references": [{"url": link, "kind": "vendor"}],
        "applicability": {"rows": [{"id": "d12", "ecosystem": "deb", "distro": "debian", "release": "12", "package": "exampled",
                                    "package_kind": "binary", "introduced": None, "fixed": "2:9.0-1", "status": "fixed",
                                    "source": {"name": "x", "url": link, "licence": "none"}}]},
        "requires": rendered.requires,
        "exposure": {"expr": rendered.expr, "description": "d", "origin": "quoted", "evidence": [{"quote": "q", "url": link}]},
        "mitigations": [], "validation": {"tier": "T3", "may_lower": False}, "provenance": {"authored_by": "pipeline", "sources": []},
        "tests": [{"name": "n", "facts": {"pkg": {}}, "expect": {"verdict": "not_applicable"}}],
    }


def ask(tmp_path, command, rendered, facts=None):
    path = tmp_path / "CVE-2099-0001.json"
    path.write_text(json.dumps(detection(rendered)), encoding="utf-8")
    argv = [BINARY, command] + (["--detection"] if command == "eval" else []) + [str(path)]
    if facts is not None:
        (tmp_path / "facts.json").write_text(json.dumps(facts), encoding="utf-8")
        argv += ["--facts", str(tmp_path / "facts.json")]
    return subprocess.run(argv, capture_output=True, text=True, timeout=120, check=False)


def verdict(tmp_path, shape, slots, *, complete=True, version="2:4.7-1", unknown=(), flat=False, **facts):
    rendered = templates.render(shape, slots | {"carriers": CARRIERS}, complete_statement=complete, flat=flat)
    package = {"version": version, "manager": "dpkg", "arch": "amd64", "source": "exampled"}
    document = {"target": {"id": "t", "transport": "ssh", "collected_at": "2026-12-25T00:00:00Z"},
                "os": {"id": "debian", "version_id": "12", "family": "debian"},
                "pkg": {"exampled": package} | facts.pop("pkg", {}), "unknown": [{"path": p, "reason": "r"} for p in unknown], **facts}
    done = ask(tmp_path, "eval", rendered, document)
    assert done.stdout, done.stderr
    return json.loads(done.stdout)["verdict"]


def running(program, *settings, **change):
    entries = [{"start": "systemd", "name": f"{n}.service", "enabled": True, "running": True, "exe": f"/usr/sbin/{program}", "replaced": False,
                "args": [], "config": [f"/etc/{n}.conf"], "listen": [], "settings": s} | change for n, s in enumerate(settings)]
    return {"instances": {program: entries}}


def place(value, block=None, blocks=None, args=None):
    out = {"value": value}
    return out | {k: v for k, v in (("block", block), ("blocks", blocks), ("args", args)) if v is not None}


@needs_scanner
@pytest.mark.parametrize("complete", [True, False])
@pytest.mark.parametrize("name", [n for n, s in library.shapes().items() if s["example"] and s["expression"]])
def test_the_lint_takes_every_example(tmp_path, name, complete):
    rendered = templates.render(name, library.shape(name)["example"], complete_statement=complete)
    lines = [line for line in ask(tmp_path, "lint", rendered).stdout.splitlines() if "[" in line and "tests_missing" not in line]
    assert lines == []


@needs_scanner
def test_server_setting(tmp_path):
    slots = {"program": "squid", "check": check("k", "is_on", default=always("on"))}
    def say(*values, **more):
        return verdict(tmp_path, "server-setting", slots | more.pop("slots", {}), **running("squid", *[{"k": v} for v in values]), **more)

    assert say([place("on")]) == say([]) == say([place("off")], []) == E
    assert say([place("off")]) == N
    assert say([place("off")], unknown=["instances.squid.complete"]) == U
    assert say([place("off")], complete=False) == U
    assert say([place("off")], slots={"other_parts": ["exampled-client"]}) == N
    assert say([place("off")], slots={"other_parts": ["exampled-client"]},
               pkg={"exampled-client": {"version": "1", "manager": "dpkg"}}) == U
    assert say([place("off")], slots={"always": [{"from": None, "before": "4.8"}]}) == E
    assert say([place("off")], slots={"always": [{"from": None, "before": "4.8"}]}, version="2:4.8-1") == N


@needs_scanner
def test_a_word_that_nobody_called_safe_is_unknown(tmp_path):
    slots = {"program": "squid", "check": check("k", "equals", ["no", "auto"], ["yes"], ((None, "4.8", "auto"), ("4.8", None, "yes")))}
    def say(settings, version="2:4.7-1"):
        return verdict(tmp_path, "server-setting", slots, version=version, **running("squid", {"k": settings}))

    assert say([place("Auto")]) == E
    assert say([place("yes")]) == N
    assert say([place("yes # why")]) == U
    assert say([]) == E
    assert say([], "2:4.8-1") == N


@needs_scanner
def test_file_setting_never_clears(tmp_path):
    path = "/etc/docker/daemon.json"
    slots = {"file": {"fact": "jsonconf", "format": "docker", "paths": [path]}, "check": check("k", "is_not_empty")}
    def say(places, **more):
        return verdict(tmp_path, "file-setting", slots, jsonconf={path: {"k": places}}, **more)

    assert say([place("x")]) == E
    assert say([]) == say([place("")]) == U


@needs_scanner
@pytest.mark.parametrize("flat", [False, True])
def test_section(tmp_path, flat):
    path, first, second = "/etc/tomcat9/server.xml", "Connector@protocol", "Connector@secret"
    slots = {"file": {"fact": "xmlconf", "format": "tomcat-server", "paths": [path]},
             "section": {"first": check(first, "matches", ["^X"]), "with": [check(second, "is_not_set")], "all": True}}
    def say(one, two):
        return verdict(tmp_path, "setting-combination", slots, flat=flat, xmlconf={path: {first: one, second: two}})

    secret = {"value": "", "redacted": True, "block": 5, "blocks": [1, 5]}
    assert say([place("X", 5, [1, 5])], []) == E
    assert say([place("X", 5, [1, 5])], [secret]) == U
    assert say([place("Y", 5, [1, 5])], []) == U
    # The secret of another connector protects nothing. The cheap form does not see that and says unknown.
    assert say([place("X", 4, [1, 4])], [secret]) == (U if flat else E)


@needs_scanner
def test_combination_over_instances(tmp_path):
    slots = {"program": "httpd", "clauses": [{"any_of": [check("a", "is_set"), rule("r", (1, "^P$"))]}, {"any_of": [check("b", "is_on", default=always("off"))]}]}
    def say(*settings):
        return verdict(tmp_path, "setting-combination", slots, **running("httpd", *[{"a": [], "b": [], "r": []} | s for s in settings]))

    on = [place("on")]
    assert say({"a": on, "b": on}) == say({"r": [place("x P", args=["x", "P"])], "b": on}) == E
    assert say({"a": on}) == say({"b": on}) == say({"a": on}, {"b": on}) == N


@needs_scanner
def test_rule_text(tmp_path):
    slots = {"program": "nginx", "rules": [rule("rewrite", (1, "[?]"))], "examples": []}
    def say(*rules):
        return verdict(tmp_path, "rule-text", slots, **running("nginx", {"rewrite": [place(" ".join(r), args=r) for r in rules]}))

    assert say(["^/a$", "/b"], ["^/a$", "/b?c"]) == E
    assert say(["^/a$", "/b"]) == U
    assert say() == N


@needs_scanner
def test_related_directives(tmp_path):
    slots = {"program": "nginx", "first": [rule("a", (None, "on"))], "second": [rule("b")], "relation": "same_or_nested"}
    def say(a, b):
        return verdict(tmp_path, "related-directives", slots, **running("nginx", {"a": a, "b": b}))

    outer, inner, other = ([place("on", n, blocks)] for n, blocks in ((2, [1, 2]), (3, [1, 2, 3]), (4, [1, 4])))
    assert say(outer, outer) == say(outer, inner) == say(inner, outer) == E
    assert say(inner, other) == U
    assert say(outer, []) == say([], outer) == N


@needs_scanner
def test_one_line_is_no_pair(tmp_path):
    slots = {"program": "nginx", "first": [rule("a", (None, "[?]"))], "second": [rule("a", (None, "[$]1"))], "relation": "anywhere"}
    def say(*lines):
        return verdict(tmp_path, "related-directives", slots, **running("nginx", {"a": [place(line) for line in lines]}))

    assert say("?$1") == U
    assert say("?$1", "x") == E


@needs_scanner
def test_server_role(tmp_path):
    slots = {k: v for k, v in library.shape("server-role")["example"].items() if k != "carriers"}
    def say(role, schannel, version="2:4.7-1", logons=()):
        settings = {"global/server role": role, "global/domain logons": list(logons), "global/server schannel": schannel}
        return verdict(tmp_path, "server-role", slots, version=version, **running("smbd", settings))

    controller, member = [place("active directory domain controller")], [place("member server")]
    assert say(controller, []) == say(controller, [place("no")], "2:4.9-1") == say([], [], logons=[place("yes")]) == E
    assert say(controller, [], "2:4.9-1") == say(controller, [place("yes")]) == say(member, []) == say([], []) == N
    assert say([place("something new")], []) == U


@needs_scanner
def test_fix_by_setting(tmp_path):
    slots = {"program": "postfix", "clauses": [{"any_of": [check("k", "equals", ["no"], ["yes"], always("no"))]}], "known_from": [{"from": "4.7", "before": None}]}
    def say(settings, version):
        return verdict(tmp_path, "fix-by-setting", slots, version=version, **running("postfix", {"k": settings}))

    assert say([], "2:4.7-1") == E  # updated, and nobody switched the setting on
    assert say([place("yes")], "2:4.7-1") == N
    assert say([place("yes")], "2:4.6-1") == U  # the project did not know the setting yet, and a distribution can have added it
    assert say([], "2:4.6-1") == E and say([place("no")], "2:4.6-1") == E
    without = {k: v for k, v in slots.items() if k != "known_from"}
    assert verdict(tmp_path, "fix-by-setting", without, version="2:4.7-1", **running("postfix", {"k": [place("yes")]})) == U


@needs_scanner
def test_service_and_port(tmp_path):
    def say(shape, slots, *instances, **more):
        return verdict(tmp_path, shape, {"program": "telnetd"} | slots, instances={"telnetd": list(instances)}, **more)

    off = {"start": "systemd", "name": "a", "enabled": False, "running": False}
    waiting = {"start": "socket", "name": "a", "enabled": True, "running": False, "exe": "/usr/sbin/telnetd", "args": [], "config": [], "listen": [], "settings": {}}
    open_port = waiting | {"running": True, "replaced": False, "listen": [{"proto": "tcp", "address": "0.0.0.0", "port": 23}]}
    local = open_port | {"listen": [{"proto": "tcp", "address": "127.0.0.1", "port": 23}]}
    assert say("service-used", {}, waiting) == E
    assert say("service-used", {}) == say("service-used", {}, off) == N
    port = {"port": {"proto": "tcp", "port": 23}}
    assert say("listening-service", port, open_port) == E
    assert say("listening-service", port, local) == say("listening-service", port, waiting) == U
    assert say("listening-service", port) == N


@needs_scanner
def test_kernel_module(tmp_path):
    def say(slots, module, **more):
        state = {"loaded": False, "builtin": False, "available": True, "blocked": False, "blacklisted": False} | module
        return verdict(tmp_path, "kernel-module", {"modules": ["m"], "reach": "loadable"} | slots, kmod={"m": state}, **more)

    assert say({}, {}) == say({}, {"blacklisted": True}) == say({}, {"blocked": True, "loaded": True}) == say({}, {"blocked": True, "builtin": True}) == E
    assert say({}, {"blocked": True}) == say({}, {"available": False}) == N
    assert say({"reach": "loaded"}, {}) == U
    assert say({"reach": "loaded"}, {"loaded": True}) == E
    assert say({"reach": "loaded"}, {"blocked": True}) == N
    kernel = {"release": "6.1.0-1-amd64", "args": {"initcall_blacklist": ["m_init"]}}
    assert say({"boot_functions": ["m_init"]}, {}, kernel=kernel) == U
    assert say({"boot_functions": ["other_init"]}, {}, kernel=kernel) == E


@needs_scanner
def test_kernel_setting_and_program_module(tmp_path):
    slots = {"key": "net.ipv4.ip_forward", "open_values": ["1"]}
    assert verdict(tmp_path, "kernel-setting", slots, sysctl={"net.ipv4.ip_forward": "1"}) == E
    assert verdict(tmp_path, "kernel-setting", slots, sysctl={"net.ipv4.ip_forward": "0"}) == U
    slots = {"module_of": "httpd", "modules": ["dav_module"]}
    for modules, wanted in ((["dav_module"], E), ([], U)):
        httpd = {"version": "2.4.1", "modules": modules, "directives": {"loadmodule": []}}
        assert verdict(tmp_path, "program-module", slots, httpd=httpd) == wanted


@needs_scanner
def test_the_check_of_the_example_passes_lint_and_its_tests():
    from provaforge.schemas import find_schema_dir

    path = find_schema_dir() / "forge" / "examples" / "detection.json"
    done = subprocess.run([BINARY, "lint", str(path)], capture_output=True, text=True, timeout=120, check=False)
    assert "1 of 1 detections pass" in done.stdout, done.stdout


@pytest.mark.parametrize(("value", "means"), [
    ("%u", "true"), ("/usr/local/bin/check -u '%u'", "true"), ("/bin/check --user=%u", "true"), ("/bin/check %%%u", "true"),
    ("/bin/check %U", "unknown"), ("/bin/check %%u", "unknown"), ("/bin/check", "unknown"), ("", "unknown"), ("Disabled", "unknown"),
])  # fmt: skip
def test_a_character_that_is_replaced_stands_anywhere_in_a_command(value, means):
    assert templates.value_means(check("global/check password script", "contains", ["%u"]), value) == (means if means == "true" else templates.UNKNOWN)


def test_a_word_of_a_list_is_a_whole_word():
    one = check("x", "contains", ["fruit"])
    assert [templates.value_means(one, v) for v in ("catia fruit", "fruit,catia", "fruitless")] == ["true", "true", templates.UNKNOWN]
