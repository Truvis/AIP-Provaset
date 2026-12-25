import json,sys,os,subprocess,concurrent.futures as cf,collections
G=sys.argv[1]; D=sys.argv[2]
s=json.load(open(G+"/data/sample.json"))
def get(c):
    p=D+"/cve/"+c+".json"
    if os.path.exists(p) and os.path.getsize(p)>200: return "cached"
    r=subprocess.run(["curl","-sS","-m","60","--retry","2","-A","Mozilla/5.0 research-fetch/1.0","-o",p,"-w","%{http_code}","https://cveawg.mitre.org/api/cve/"+c],capture_output=True,text=True)
    return r.stdout.strip()
with cf.ThreadPoolExecutor(8) as ex:
    res=list(ex.map(get,[x["cve"] for x in s]))
print(collections.Counter(res))
