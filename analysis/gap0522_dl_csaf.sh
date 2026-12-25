#!/bin/bash
S=$1; UA="research-fetch/1.0"
mkdir -p $S/debian $S/msrc $S/csaf/cisco $S/csaf/pan $S/csaf/siemens $S/csaf/se $S/csaf/aruba
curl -sSL -m 600 -A "$UA" -o $S/debian/tracker.json https://security-tracker.debian.org/tracker/data/json
echo "debian done $(stat -c %s $S/debian/tracker.json)"
for m in 2026-Jan 2026-Feb 2026-Mar 2026-Apr 2026-May 2026-Jun 2026-Jul 2026-Aug 2026-Sep 2026-Oct 2026-Nov 2026-Dec Dec-2026; do
  curl -sSL -m 600 -A "$UA" -H "Accept: application/json" -o $S/msrc/$m.json https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/$m; echo "msrc $m $(stat -c %s $S/msrc/$m.json)"; sleep 1
done
grep "^2026/" $S/idx/cisco_index | while read p; do f=$(basename $p); curl -sSL -m 120 -A "$UA" -o $S/csaf/cisco/$f https://www.cisco.com/.well-known/csaf/$p; sleep 0.3; done; echo "cisco done $(ls $S/csaf/cisco | wc -l)"
grep "^2026/" $S/idx/pan_index | while read p; do f=$(basename $p); curl -sSL -m 120 -A "$UA" -o $S/csaf/pan/$f https://security.paloaltonetworks.com/.well-known/csaf/$p; sleep 0.3; done; echo "pan done $(ls $S/csaf/pan | wc -l)"
grep "^2026/" $S/idx/se_index | while read p; do f=$(basename $p); curl -sSL -m 120 -A "$UA" -o $S/csaf/se/$f https://www.se.com/.well-known/csaf/$p; sleep 0.3; done; echo "se done $(ls $S/csaf/se | wc -l)"
grep "^2026/" $S/idx/aruba_index | while read p; do f=$(basename "$p"); curl -sSL -m 120 -A "$UA" -o "$S/csaf/aruba/$f" "https://csaf.arubanetworking.hpe.com/$p"; sleep 0.3; done; echo "aruba done $(ls $S/csaf/aruba | wc -l)"
python3 -I - "$S" <<'PY'
import json,sys,subprocess,time,os
S=sys.argv[1]
d=json.load(open(S+'/idx/siemens_feed'))
n=0
for e in d['feed']['entry']:
    if e.get('updated','').startswith('2026') or e.get('published','').startswith('2026'):
        href=[l['href'] for l in e['link'] if l['rel']=='self'][0]
        out=S+'/csaf/siemens/'+os.path.basename(href)
        subprocess.run(['curl','-sSL','-m','120','-A','research-fetch/1.0','-o',out,href]); n+=1; time.sleep(0.2)
print('siemens done',n)
PY
