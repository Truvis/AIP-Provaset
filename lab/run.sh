#!/bin/sh
# Runs the lab harness with the repository defaults (bin/provaset, image provaset:dev,
# dist/content), without building or signing anything first as "make e2e" does.
# Arguments are passed on to lab/e2e.py, for example:
#
#   lab/run.sh --dry-run
#   lab/run.sh --fixtures ssh-vuln,ssh-fixed --modes docker
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec python3 "$here/e2e.py" "$@"
