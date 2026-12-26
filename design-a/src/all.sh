#!/bin/sh
# Writes the pages, checks them and takes the pictures. css/, app.js, sample.js, search.js and report.js in ../site are written by hand.
cd "$(dirname "$0")" && set -e
nice -n 15 python3 build.py; python3 story.py; python3 plan_check.py; nice -n 15 node check.js; nice -n 15 node behave.js; nice -n 15 node shots.js; nice -n 15 node sheet.js
