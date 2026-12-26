import json,sys
S='/tmp/claude-0/s/972188543131/scratchpad/applies/'
d=json.load(open(S+'plan/applies-here.json'))['flaws']; s=json.load(open(S+'kernel/sorted.json'))
for f in d:
    if f['package']=='linux' and f['answer']=='not here' and f.get('door') in sys.argv[1:]:
        e=s[f['cve']]; print(f['door'],f['cve'],','.join(e['modules']) or ('BUILTIN' if e['builtin'] else '-'),'|',' '.join(e['files'][:4]),'|',f['title'][:110],'|',f['facts'][0])
