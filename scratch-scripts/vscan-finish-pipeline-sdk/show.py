import json,sys
d=json.load(open(sys.argv[1]))
f=sys.argv[2:] 
for r in d['rows']:
    if not f or r['distro'] in f or (r['distro'] is None): print(r['id'],'|',r['distro'],r['release'],r['package'],r['status'],r['introduced'],r['fixed'])
print('SKIPPED')
for s in d['skipped']: print(s)
