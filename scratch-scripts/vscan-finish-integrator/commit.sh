#!/bin/sh
# usage: commit.sh <message-file>; adds the trailer
cat "$1" /tmp/claude-0/s/972188543131/scratchpad/vscan-finish-integrator/trailer | git -C /home/user/vscan commit -q -F -
