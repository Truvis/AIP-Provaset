import os,sys,collections
root=sys.argv[1]
ext={'.py':'py','.go':'go','.rs':'rs','.c':'c','.h':'c','.cpp':'cpp','.nasl':'nasl','.inc':'nasl','.ts':'ts','.js':'js'}
tot=collections.Counter(); test=collections.Counter(); files=collections.Counter()
for dp,dn,fn in os.walk(root):
    if '/vendor/' in dp or '/node_modules/' in dp or '/testdata' in dp or '/test-fixtures' in dp or '/snapshots' in dp: continue
    for f in fn:
        e=os.path.splitext(f)[1]
        if e not in ext: continue
        p=os.path.join(dp,f)
        try:
            n=sum(1 for l in open(p,errors='replace') if l.strip())
        except Exception: continue
        istest = f.endswith('_test.go') or '/tests/' in p or '/test/' in p or f.startswith('test_')
        (test if istest else tot)[ext[e]]+=n
        files[ext[e]]+=1
print(root, 'nontest', dict(tot), 'test', dict(test), 'files', dict(files))
