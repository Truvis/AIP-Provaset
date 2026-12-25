import json,subprocess,time,copy
S="/tmp/claude-0/s/972188543131/scratchpad/vscan-finish-security"
d=json.load(open("/home/user/vscan/content/detections/CVE-2024-47176.json"))
K='kv["/etc/cups/cups-browsed.conf"]["browseremoteprotocols"]'
rx='((([a-z]{0,10}){0,10}){0,9}b)+$'
d["exposure"]["expr"]=f'(unit["cups-browsed.service"].enabled || unit["cups-browsed.service"].active || listening("udp", 631)) && ({K}.exists(t, t.matches("(?i)^cups$")) || {K}.exists(t, t.matches("{rx}")))'
json.dump(d,open(S+"/cel.json","w"))
r=subprocess.run([S+"/vscan","lint",S+"/cel.json"],capture_output=True,text=True); print(r.stdout[-700:])
for n,l in ((100,1000),(1000,1000)):
    f={"os":{"id":"debian","version_id":"12","family":"debian"},"pkg":{"cups-browsed":{"version":"1.28.17-3","source":"cups-filters","manager":"dpkg","arch":"amd64"}},
     "unit":{"cups-browsed.service":{"enabled":True,"active":True}},"listeners":[],
     "kv":{"/etc/cups/cups-browsed.conf":{"browseremoteprotocols":["a"*l]*n}}}
    json.dump(f,open(S+"/celfacts.json","w")); t=time.time()
    try:
        r=subprocess.run([S+"/vscan","eval","--detection",S+"/cel.json","--facts",S+"/celfacts.json"],capture_output=True,text=True,timeout=100)
        print(n,l,"secs",round(time.time()-t,1),"exit",r.returncode,(r.stderr or r.stdout)[-300:].replace("\n"," ")[:300])
    except subprocess.TimeoutExpired: print(n,l,"timeout 100s")
