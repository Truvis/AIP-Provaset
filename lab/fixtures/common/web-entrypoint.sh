#!/bin/sh
# Entry point of the web and proxy fixtures.
#
# /usr/local/lib/lab/start is written during the build and starts the
# services of the state. Without it nothing runs. The services go into the
# background, as an init system would leave them, and the container stays up
# even when one of them ends: the state assertions of fixtures.yaml say
# whether the fixture is what it should be.
set -u
if [ -f /usr/local/lib/lab/start ]; then
    . /usr/local/lib/lab/start
fi
exec sleep infinity
