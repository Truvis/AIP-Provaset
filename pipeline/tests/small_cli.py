"""The command line in a process of its own, for tests: the lists there have a few rows, and the real sizes would close the gate of each first batch."""

import sys

from provaforge import cli
from provaforge.bundles import sizes

sizes.table = dict
sys.exit(cli.main())
