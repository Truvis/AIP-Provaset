# reads Red Hat's VEX archive once, keeps for each open CVE of Debian 13 what a program can read
import json,tarfile,zstandard,re,os,sys
B='/tmp/claude-0/s/972188543131/scratchpad/'
u=json.load(open(B+'applies/plan/universe.json'))
want={'cve-'+c for v in list(u['un'].values())+list(u['ud'].values()) for c in v}
out=open(B+'applies/plan/dl/rh.jsonl','w'); n=0; m=0
with open(B+'cov-pipeline/feeds/rh-vex.tar.zst','rb') as fh:
    st=zstandard.ZstdDecompressor(max_window_size=1<<27).stream_reader(fh,read_size=1<<20)
    t=tarfile.open(fileobj=st,mode='r|')
    for e in t:
        n+=1
        k=os.path.basename(e.name).lower().removesuffix('.json')
        if k not in want or not e.isfile(): continue
        if e.size>60_000_000: continue
        d=json.load(t.extractfile(e)); v=d['vulnerabilities'][0]; m+=1
        notes={x.get('title') or x.get('category'):x['text'] for x in v.get('notes',[])}
        out.write(json.dumps({'id':k[4:],'statement':notes.get('Statement'),
          'flags':sorted({f['label'] for f in v.get('flags',[])}),
          'work':sorted({r['details'] for r in v.get('remediations',[]) if r['category'] in('workaround','mitigation')}),
          'status':{a:len(b) for a,b in v.get('product_status',{}).items()},
          'vector':[s['cvss_v3']['vectorString'] for s in v.get('scores',[]) if 'cvss_v3' in s][:1],
          'keys':sorted(notes)})+'\n')
print(n,m)
