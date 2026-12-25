import os,sys,re,statistics,collections
root=sys.argv[1]
tot=0
res={}
for d in sorted(os.listdir(root)):
    files=[]
    for dp,dn,fn in os.walk(os.path.join(root,d)):
        for f in fn: files.append(os.path.join(dp,f))
    tot+=len(files)
    lens=[]
    for p in files:
        try: lens.append(sum(1 for _ in open(p,errors='replace')))
        except Exception: pass
    res[d]=(len(files),statistics.median(lens) if lens else 0)
    print(d,len(files),'median lines',res[d][1])
print('total files',tot)
def cnt(d,pat,flags=re.I):
    n=0;tot=0
    for dp,dn,fn in os.walk(os.path.join(root,d)):
        for f in fn:
            tot+=1
            t=open(os.path.join(dp,f),errors='replace').read()
            if re.search(pat,t,flags): n+=1
    return n,tot
print('palo_alto global-protect',cnt('palo_alto',r'global-?protect'))
print('cisco webvpn',cnt('cisco',r'webvpn'),'cisco_asa webvpn',cnt('cisco_asa',r'webvpn'))
print('cisco ip http server',cnt('cisco',r'ip http (secure-)?server'),'cisco_xr',cnt('cisco_xr',r'http server'))
print('fortios ssl vpn',cnt('fortios',r'vpn ssl|ssl-vpn|sslvpn'))
print('juniper web-management',cnt('juniper',r'web-management'))
print('f5 total', res.get('f5_bigip_imish',(0,))[0]+res.get('f5_bigip_structured',(0,))[0])
