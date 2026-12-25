import os,sys
root=sys.argv[1]; exts=tuple(sys.argv[2].split(','))
non=test=0; nfiles=0
for dp,dn,fn in os.walk(root):
    if any(s in dp for s in ('/vendor/','/node_modules/','/testdata','/test-fixtures','/snapshots')): continue
    for f in fn:
        if not f.endswith(exts): continue
        p=os.path.join(dp,f)
        if os.path.islink(p): continue
        n=sum(1 for l in open(p,errors='replace') if l.strip())
        t = f.endswith('_test.go') or '/tests/' in p or '/test/' in p or f.startswith('test_') or f=='conftest.py'
        if t: test+=n
        else: non+=n
        nfiles+=1
print(root,'nontest',non,'test',test,'files',nfiles)
