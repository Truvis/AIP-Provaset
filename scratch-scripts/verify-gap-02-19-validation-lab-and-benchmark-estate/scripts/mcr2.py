import json,sys,re,collections
t=json.load(open(sys.argv[1]))['tags']
pats={'bare':r'10\.0\.\d+\.\d+','bare+arch':r'10\.0\.\d+\.\d+(-(amd64|arm64))?','bare+anydash':r'10\.0\.\d+\.\d+(-[a-z0-9]+)?','bare+lang':r'10\.0\.\d+\.\d+(_[a-z-]+)?'}
for k,p in pats.items():
    print(k,sum(1 for x in t if re.fullmatch(p,x)))
suf=collections.Counter(re.sub(r'^10\.0\.\d+\.\d+','',x) for x in t if re.match(r'10\.0\.\d+\.\d+',x))
print(suf.most_common(12))
print('distinct build.UBR overall',len({re.match(r'10\.0\.(\d+\.\d+)',x).group(1) for x in t if re.match(r'10\.0\.\d+\.\d+',x)}))
kb=[x for x in t if re.search(r'kb\d+',x,re.I)]
print('distinct KB numbers',len({re.search(r'kb(\d+)',x,re.I).group(1) for x in kb}))
print(collections.Counter(re.sub(r'KB\d+','KB#',x,flags=re.I) for x in kb).most_common(12))
