"""Versions of a project against versions of a package. Every case here is one that the first blind trial met."""

import pytest

from provaforge.forge import upstream


@pytest.mark.parametrize("text", ["1.28.3", "9.8p1", "8.2", "v2.4.49", "9.0.0.M11", "27.1.1", "4.15-rc2", "7.0"])
def test_a_version_of_the_project(text):
    assert upstream.is_project_version(text)


@pytest.mark.parametrize("text", ["1.22.1-9+deb12u4", "2:4.13.17~dfsg-0ubuntu0.21.04.1", "0:2.4.53-11.el9", "2.4.41-4ubuntu3.5", "5:6.0.16-1ubuntu1.1", "3.7.9-0+deb12u1", "", None])
def test_a_build_of_a_distribution_is_none(text):
    assert not upstream.is_project_version(text)


@pytest.mark.parametrize("package,project", [("1:1.28.3-1~bookworm", "1.28.3"), ("26.1.5+dfsg1-2", "26.1.5"), ("1:3.6.9+really3.6.8+90~g8e540c0b6d-0ubuntu5.3+esm1", "3.6.8"),
                                             ("9.8_p1-r0", "9.8p1"), ("10.1.61~us1-0ubuntu1~24.04.2", "10.1.61")])
def test_what_the_project_gave(package, project):
    assert upstream.of_package(package) == project


@pytest.mark.parametrize("ecosystem,fixed,wanted", [("deb", "1.28.3-1", True), ("deb", "3.7.9-0+deb12u1", True), ("deb", "26.1.5+dfsg1-2", False), ("deb", "3.6.4-1ubuntu1.3", False),
                                                    ("apk", "2.4.56-r0", True), ("apk", "2.4.56-r2", False), ("rpm", "0:2.4.57-1.el9", True), ("rpm", "0:2.4.53-7.el9_1.5", False)])
def test_whether_the_fix_came_with_a_version_of_the_project(ecosystem, fixed, wanted):
    assert upstream.came_with_the_project(ecosystem, fixed) is wanted


def test_the_packages_of_one_source():
    names = ["libtomcat9-java", "libtomcat10-java", "tomcat", "tomcat-lib"]
    assert upstream.of_source(names, "tomcat10") == ["libtomcat10-java"]
    assert upstream.of_source(names, "tomcat") == ["tomcat", "tomcat-lib"]
    assert upstream.of_source(["redis-server", "valkey-server"], "redis") == ["redis-server"]
    assert upstream.of_source(["phpX.Y-fpm"], "something") == ["phpX.Y-fpm"]  # a name that tells nothing takes none away
