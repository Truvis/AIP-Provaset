# functions that the repairs touch: the name in the head of each hunk and the functions that begin inside one
import re,os,json,sys
D,O=sys.argv[1:3]; out={}
fn=re.compile(r'^(?:[a-zA-Z_][\w\s\*]*?[\s\*])?([a-z_]\w+)\s*\(')
KW={'if','for','while','switch','return','sizeof','defined','DEFINE_MUTEX','EXPORT_SYMBOL','EXPORT_SYMBOL_GPL','module_init','module_exit','__acquires','__releases'}
for f in sorted(os.listdir(D)):
    c=f[:-6]; r={}; cur=None
    for l in open(os.path.join(D,f),errors='replace'):
        if l.startswith('diff --git'): cur=l.split(' b/')[-1].strip(); continue
        if not cur or not cur.endswith(('.c','.h')) or cur.startswith(('tools/','Documentation','samples')) or 'test' in os.path.basename(cur): continue
        m=re.match(r'@@ [^@]*@@ ?(.*)',l)
        t=m[1] if m else (l[1:] if l[:1] in ' -' else None)
        if not t: continue
        m=fn.match(t.rstrip())
        if m and m[1] not in KW and not t.rstrip().endswith(';'): r.setdefault(cur,set()).add(m[1])
    out[c]={k:sorted(v) for k,v in r.items()}
json.dump(out,open(O,'w'),indent=0); print(len(out),sum(1 for v in out.values() if v),'with a function')
