# Rules of the nginx fixtures

`CVE-2026-42945/` and `CVE-2026-9256/` hold one file per state of the dossier with the same name. The text is the `configuration` of `content/dossiers/<ID>/states.yaml`, word for word. `lab/test_e2e.py` compares the two. `both.conf` has the vulnerable rules of both, for the states that are about the place of a setting and not about its text. `php/` has the rules of CVE-2019-11043 in the same way.

The files are the content of a `server` block. `common/nginx-state.sh` puts them into a configuration during the build.

They are configurations that the vendors name as the condition. There is no request in here, and no fixture gets one that reaches these rules.
