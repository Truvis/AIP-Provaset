# Configurations of the Squid fixtures

One complete `squid.conf` per state of `content/dossiers/CVE-2025-62168/states.yaml` with the same name, word for word. `lab/test_e2e.py` compares the two. `common/squid-state.sh` puts the file in place during the build and adds one line with the marker string of the lab.
