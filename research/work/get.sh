#!/bin/bash
# get.sh name url : download one page, keep it, print its state
W=/tmp/claude-0/s/972188543131/scratchpad/console-design-2/research
curl -sSL -m 60 --compressed -o $W/dl/pages/$1.html -w "$1 %{http_code} %{size_download} %{url_effective}\n" "$2"
python3 -I $W/work/txt.py $W/dl/pages/$1.html > $W/dl/pages/$1.txt
