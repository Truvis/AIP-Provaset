# patches of the kernel flaws the study calls "not here": the functions they touch. Source: git.kernel.org, public.
import json,os,re,sys,subprocess,concurrent.futures as cf,time
S='/tmp/claude-0/s/972188543131/scratchpad/applies/'; O=sys.argv[1]
d=json.load(open(S+'plan/applies-here.json'))['flaws']; r=json.load(open(S+'kernel/flaws.json'))['rec']
def one(c):
    p=f'{O}/{c}.patch'
    if os.path.exists(p) and os.path.getsize(p)>200: return c,'have'
    refs=[x for x in (r.get(c) or {}).get('r',[]) if '/stable/c/' in x]
    for u in refs[-1:]+refs[:1]:
        sha=u.rsplit('/',1)[1]
        for url in (f'https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/patch/?id={sha}',f'https://github.com/gregkh/linux/commit/{sha}.patch'):
            b=subprocess.run(['curl','-sSfL','-m','40',url],capture_output=True).stdout
            if b.startswith(b'From ') and b'diff --git' in b: open(p,'wb').write(b); return c,'got'
            time.sleep(1)
    return c,'none '+str(refs[:1])
L=[f['cve'] for f in d if f['package']=='linux' and f['answer']=='not here']
with cf.ThreadPoolExecutor(5) as ex:
    n={}
    for c,s in ex.map(one,L):
        n[s.split()[0]]=n.get(s.split()[0],0)+1
        if s.startswith('none'): print(c,s,flush=True)
print(n)
