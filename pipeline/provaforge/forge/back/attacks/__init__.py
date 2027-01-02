"""The library of attacks (F7): every class of counterexample as code that takes any check.

Three kinds of cases:

- rows.py    published and derived versions on every release with a row. Facts only.
- place.py, text.py, moment.py    machines in a container: they start from a
  machine that is safe, and change one thing so that the flaw is open.
- facts.py   the same classes on facts written by code, for a check without a kit.

The truth of a case is never what the scanner says: the program's own test
command decides, the version list of the vendor, or the process list.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable


# The programs whose places the scanner lists: internal/model, the fact instances. A test compares the two.
LISTED = ("sshd", "nginx", "httpd", "smbd", "nmbd", "winbindd", "samba", "php-fpm", "squid", "redis-server", "postfix", "named", "mongod", "tomcat", "telnetd", "miniserv")


@dataclass
class Case:
    """One machine for one step of a class, made from a machine that is safe."""

    klass: str
    step: str
    build: str  # what was changed, for a person
    make: str  # shell
    look: str  # shell: the settings of the instance that counts, by the program's own test
    up: str = "true"  # shell: status 0 when that instance runs or starts on its own
    docker: list[str] = field(default_factory=list)
    account: str = "65534:65534"  # the account without root
    views: tuple[str, ...] = ("live_root", "live_user", "offline")
    wants: str = "open"  # "safe" for a class of wrong alarms
    truth: str | None = None  # for a class about versions: exposed whatever the settings say
    truth_by: str = "The program's own test command with the same arguments."
    limit: str | None = None
    note: str = ""
    light: bool = False  # changes the text of the main file only, so many such cases can share a container
    # For a state about packages: "look" prints packages, and this says why the state was not reached, from them and the version of the program
    holds: Callable[[str, str], str | None] | None = None
    program_of: str = ""  # a fixture whose program file is put at /lab-scan/other-program
    needs: str = ""  # shell: whether the image has what this step is about. Without it the step fits no machine of this kit

    @property
    def id(self) -> str:
        return f"{self.klass}/{self.step.replace(' ', '-')}" + (f"/{self.note}" if self.note else "")


class DoesNotFit(Exception):
    """This step makes no sense for this program or init system."""
