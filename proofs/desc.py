import json,sys,re
S='/tmp/claude-0/s/972188543131/scratchpad/applies/'
r=json.load(open(S+'kernel/flaws.json'))['rec']
n=int(sys.argv[1])
for c in sys.argv[2:]:
    c='CVE-'+c if not c.startswith('CVE') else c
    e=r.get(c)
    if not e: print('##',c,'no record'); continue
    d=e['d'].split('resolved:',1)[-1].strip(); d=re.sub(r'\n(?!\n)',' ',d)
    print('##',c,e['t']); print(d[len(e['t']):n].strip() if d.startswith(e['t']) else d[:n]); print()
