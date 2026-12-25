import os,sys,re,collections
root=sys.argv[1]
compose=[];dockerfiles=[]
for dp,dn,fn in os.walk(root):
    if '.git' in dp.split(os.sep): continue
    for f in fn:
        p=os.path.join(dp,f)
        if f in ('docker-compose.yml','docker-compose.yaml','compose.yml','compose.yaml'): compose.append(p)
        if f=='Dockerfile' or f.startswith('Dockerfile'): dockerfiles.append(p)
print('compose files',len(compose))
top=collections.Counter(os.path.relpath(p,root).split(os.sep)[0] for p in compose)
print('top-level dirs with compose',len(top), 'has base dir?',os.path.isdir(os.path.join(root,'base')))
# compose using vulhub/* image
vh=0
for p in compose:
    t=open(p,errors='replace').read()
    if re.search(r'image:\s*["\']?vulhub/',t): vh+=1
print('compose with vulhub/ image',vh)
base=[p for p in dockerfiles if os.path.relpath(p,root).split(os.sep)[0]=='base']
print('Dockerfiles total',len(dockerfiles),'under base/',len(base))
apps=collections.Counter(os.path.relpath(p,root).split(os.sep)[1] for p in base)
print('base apps',len(apps))
# literal version string heuristic: dir name version appears in Dockerfile text
lit=0; nonvh=0; dl=0; pm=0
for p in base:
    rel=os.path.relpath(p,root).split(os.sep)
    ver=rel[2] if len(rel)>3 else None
    t=open(p,errors='replace').read()
    if ver and ver in t: lit+=1
    m=re.search(r'^\s*FROM\s+(\S+)',t,re.M|re.I)
    if m and not m.group(1).startswith('vulhub/'): nonvh+=1
    if re.search(r'\b(wget|curl|ADD\s+https?://)',t): dl+=1
    if re.search(r'\b(apt-get|apt |yum|apk|pip3? install|npm install|gem install|dnf)\b',t): pm+=1
print('version dir literal in Dockerfile',lit,'pct',round(100*lit/len(base),1))
print('FROM non-vulhub',nonvh,'download',dl,'pkgmgr',pm)
# any version-like literal
anyver=sum(1 for p in base if re.search(r'\d+\.\d+(\.\d+)?',open(p,errors='replace').read()))
print('any x.y literal',anyver)
depth=collections.Counter(len(os.path.relpath(p,root).split(os.sep)) for p in base)
print('depth dist',depth)
