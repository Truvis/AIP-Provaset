"""Is every address of the present console in PLAN.md, and is every sample that PLAN.md and BUILD.md name there? Reads the route table, changes nothing."""
import re,glob,os,sys
H=os.path.dirname(os.path.abspath(__file__)); W=sys.argv[1] if len(sys.argv)>1 else '/home/user/provaset-pages/internal/console/web'
src=''.join(open(f).read() for f in glob.glob(W+'/routes*.go')+[W+'/server.go'])
old={re.sub(r'^(GET|POST) ','',a) for a in re.findall(r'Pattern:\s*"([^"]+)"',src)+re.findall(r'"((?:GET|POST) /[^"]*)"',src)}
old={a for a in old if not a.startswith('/api/')}
plan=open(H+'/../PLAN.md').read(); named=set(re.findall(r'`(/[^`]*)`',plan))
bad=sorted(old-named); print(len(old),'addresses,',len(bad),'missing in PLAN.md',*bad,sep='\n' if bad else ' ')
for f in ('PLAN.md','BUILD.md'):
    p=H+'/../'+f
    if not os.path.exists(p): continue
    t=open(p).read(); gone=sorted({a for a in re.findall(r'`([\w-]+\.html)[^`]*`',t) if not os.path.exists(f'{H}/../site/{a}')}); print(f,'names pages that are not there:',gone or 'none')
    if re.search('[\u2014\u2013]',t): print(f,'has a dash')
