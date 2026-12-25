import json,sys
d=json.load(open(sys.argv[1]))
print(d.get('manifest'))
r=d['regions']
for reg,items in r.items():
    for k,v in items.items():
        it=v.get('Instance Type') or k
        if it in ('m8i.8xlarge','m7i.8xlarge','m5.large','m7i.metal-24xl','m8i.4xlarge','c8i.8xlarge','m8i.metal-48xl','m7i.metal-48xl'):
            print(reg,it,v.get('price'),v.get('vCPU'),v.get('Memory'))
