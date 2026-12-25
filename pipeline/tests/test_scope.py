"""The scope file."""

from __future__ import annotations

import pytest
from conftest import FIXTURES

from provaforge import config
from provaforge.scope import DEFAULT_SCOPE_FILE, load_scope, parse_scope
from provaforge.util import PipelineError


def test_fixture_scope_loads(scope):
    assert [e.name for e in scope.packages] == ["openssh", "cups-filters", "cups-browsed", "nginx"]
    assert scope.binaries_for("openssh") == ("openssh-server",)
    assert scope.binaries_for("unknown") == ()
    assert scope.product_matches() == {"nginx": ["nginx"], "openssh": ["openssh"]}
    assert scope.alpine_releases == ("3.20", "3.21", "3.22")
    assert scope.extra_advisories["CVE-2024-47176"] == ("https://access.redhat.com/security/vulnerabilities/RHSB-2024-002",)


def test_matching_is_by_whole_word_and_case_insensitive(scope):
    assert scope.matched(["OpenSSH"]) == ["openssh", "product:openssh"]
    assert scope.matched(["nginx web server, nginx plus"]) == ["nginx", "product:nginx"]
    assert scope.matched(["openprinting", "cups-browsed"]) == ["cups-filters", "cups-browsed"]
    assert scope.matched(["openssh2go", "snginx"]) == []
    assert scope.matched([]) == []


def test_default_scope_and_example_are_valid():
    default = load_scope(None)
    assert default.path == str(DEFAULT_SCOPE_FILE)
    assert "openssh" in [e.name for e in default.packages]
    example = load_scope(FIXTURES.parents[1] / "scope.example.yaml")
    assert [e.name for e in example.packages] == [e.name for e in default.packages]


@pytest.mark.parametrize(
    "document, message",
    [
        ([], "must be a mapping"),
        ({"pkgs": []}, "unknown keys"),
        ({"packages": [{"match": ["x"]}]}, "needs a name"),
        ({"packages": [{"name": "bad name!"}]}, "not a package or product name"),
        ({"packages": [{"name": "a", "command": "id"}]}, "unknown keys"),
        ({"alpine_releases": ["v3.20"]}, "alpine_releases"),
        ({"advisory_hosts": ["HTTPS://x"]}, "not a lower-case host name"),
        ({"advisory_hosts": ["www.tenable.com"]}, "clean-room"),
        ({"extra_advisories": {"CVE-2024-1": ["https://ubuntu.com/x"]}}, "not a CVE id"),
        ({"extra_advisories": {"CVE-2024-6387": ["http://ubuntu.com/x"]}}, "not an https URL"),
        ({"extra_advisories": {"CVE-2024-6387": ["https://www.qualys.com/x"]}}, "clean-room"),
    ],
)
def test_bad_scope_files_are_refused(document, message):
    with pytest.raises(PipelineError, match=message):
        parse_scope(document, "test")


def test_unreadable_or_invalid_yaml(tmp_path):
    with pytest.raises(PipelineError, match="cannot read"):
        load_scope(tmp_path / "missing.yaml")
    bad = tmp_path / "bad.yaml"
    bad.write_text("packages: [unclosed")
    with pytest.raises(PipelineError, match="not valid YAML"):
        load_scope(bad)


def test_ubuntu_releases_and_package_names():
    scope = parse_scope({"packages": [{"name": "nginx", "match": ["nginx"]}], "ubuntu_releases": ["24.04"]})
    assert scope.ubuntu_releases == ("24.04",) and parse_scope({"packages": [{"name": "nginx", "match": ["nginx"]}]}).ubuntu_releases == config.DEFAULT_UBUNTU_RELEASES
    assert scope.has_package("nginx") and not scope.has_package("nginx-mod") and not scope.has_package("haproxy")
    with pytest.raises(PipelineError, match="ubuntu_releases must be a list"):
        parse_scope({"packages": [{"name": "nginx", "match": ["nginx"]}], "ubuntu_releases": [24.04]})
