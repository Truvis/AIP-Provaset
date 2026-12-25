#!/bin/sh
# Entry point of "make e2e": runs the lab harness with the repository defaults
# (bin/vscan, image vscan:dev, content/). Arguments are passed on to
# lab/e2e.py, for example:
#
#   lab/run.sh --dry-run
#   lab/run.sh --fixtures ssh-vuln,ssh-fixed --modes docker
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec python3 "$here/e2e.py" "$@"
