"""Who publishes documents that a program can read, and where. The ids are those of sources/register.yaml.

Looked at on 2026-12-26. Without a public form that a program can read are:
Juniper (the site answers 401), Ivanti, Check Point and Broadcom (403). For them
the CVE List stays the source. The notices of Citrix open one by one under
https://support.citrix.com/external/article/CTX579459 and are prose: what they say
beside the records is typed in data/device_typed.yaml. The notices of F5 need a
browser, and its release notes do not (f5.py).
"""

from __future__ import annotations

from ..config import FEED_HOSTS
from . import paloalto
from .shelf import Publisher

_GITHUB = "https://codeload.github.com/"
_VDE_HOST = ".csaf-tp.certvde.com"
VDE_MAKERS = tuple(host.removesuffix(_VDE_HOST) for host in FEED_HOSTS if host.endswith(_VDE_HOST))
_VDE = "https://{maker}.csaf-tp.certvde.com/.well-known/csaf/white/csaf-feed-tlp-white.json"

PUBLISHERS: dict[str, Publisher] = {
    p.id: p
    for p in (
        # Network systems
        Publisher("cisco", ("https://www.cisco.com/.well-known/csaf/changes.csv",)),
        Publisher("panw", ("https://security.paloaltonetworks.com/.well-known/csaf/changes.csv",), address=paloalto.address, by_day=True),
        Publisher("fortinet", ()),  # see fortinet.py: the documents are named by the CVE List
        Publisher("sonicwall", ()),  # one answer with every notice (sonicwall.py)
        Publisher("nvd", (), pause=6.5),  # attacked flaws without a version in any other source (nvd.py). Five requests in 30 s are allowed
        Publisher("f5", ()),  # the release notes of the newest release of each branch (f5.py)
        Publisher("virten", ()),  # two files: names and builds of the releases of VMware (cvelist/vmware.py)
        # Industrial and medical
        Publisher("cisaot", (), archive=_GITHUB + "cisagov/CSAF/tar.gz/refs/heads/develop", inside=r"csaf_files/OT/white/[0-9]{4}/[^/]+\.json"),
        Publisher("siemens", ("https://cert-portal.siemens.com/productcert/csaf/ssa-feed-tlp-white.json",)),
        Publisher("schneider", ("https://www.se.com/.well-known/csaf/changes.csv",)),
        Publisher("abb", ("https://psirt.abb.com/csaf/abb-csaf-feed-tlp-white.json",)),
        Publisher("certvde", tuple(_VDE.format(maker=maker) for maker in VDE_MAKERS)),
        Publisher("sick", ("https://www.sick.com/.well-known/csaf/white/csaf-feed-tlp-white.json",)),
    )
}
INDUSTRIAL = ("cisaot", "siemens", "schneider", "abb", "certvde", "sick")
