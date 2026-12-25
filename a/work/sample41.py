"""Sample estate. Facts per machine are invented; the verdicts are not: every
finding comes out of `provaset eval` run on the repository's detections."""
import json, subprocess, os, hashlib, datetime as dt
W = os.environ.get("PROVASET_WORK","/tmp/claude-0/s/972188543131/scratchpad/console-design/final-work")
REPO = "/home/user/vscan"
NOW = dt.datetime(2026, 12, 25, 7, 40)
TODAY = NOW.date()
CVES = ["CVE-2021-3156","CVE-2023-4911","CVE-2024-6387","CVE-2021-23017","CVE-2022-41741","CVE-2024-47176","CVE-2025-26465"]
DET = {c: json.load(open(f"{REPO}/content/detections/{c}.json")) for c in CVES}
# Sample only: five detections carry an invented reviewer, two carry none.
REVIEWED = {"CVE-2021-3156":"R. Lindqvist","CVE-2023-4911":"R. Lindqvist","CVE-2024-6387":"A. Moreau","CVE-2021-23017":"A. Moreau","CVE-2024-47176":"R. Lindqvist"}

OSN = {"debian-10":("debian","10","debian","Debian 10"),"debian-11":("debian","11","debian","Debian 11"),"debian-12":("debian","12","debian","Debian 12"),"debian-13":("debian","13","debian","Debian 13"),
 "ubuntu-20.04":("ubuntu","20.04","debian","Ubuntu 20.04"),"ubuntu-22.04":("ubuntu","22.04","debian","Ubuntu 22.04"),"ubuntu-24.04":("ubuntu","24.04","debian","Ubuntu 24.04"),
 "rhel-7":("rhel","7.9","rhel","RHEL 7.9"),"rhel-8":("rhel","8.10","rhel","RHEL 8.10"),"rhel-9":("rhel","9.4","rhel","RHEL 9.4"),"rocky-9":("rocky","9.4","rhel","Rocky Linux 9.4"),"alpine-3.19":("alpine","3.19.1","alpine","Alpine 3.19")}
LONG = "payments-ledger-reconciliation-worker-03.eu-central-1.prod.corp.example.internal"
# name, address, os, tag, owner, internet, versions, options
# versions: ssh, glibc, sudo, nginx, cups   options: resolver, mp4, lgt0, cupsoff, cupsunread, sshunread, vhkd
M = [
 ("bastion-01","10.10.0.5","debian-12","edge","Platform",1,dict(ssh="1:9.2p1-2+deb12u2",glibc="2.36-9+deb12u7",sudo="1.9.13p3-1+deb12u1"),""),
 ("bastion-02","10.10.0.6","debian-12","edge","Platform",1,dict(ssh="1:9.2p1-2+deb12u2",glibc="2.36-9+deb12u7",sudo="1.9.13p3-1+deb12u1"),"lgt0"),
 ("edge-lb-01","10.10.0.11","debian-11","edge","Platform",1,dict(ssh="1:8.4p1-5+deb11u4",glibc="2.31-13+deb11u11",nginx="1.18.0-6"),"resolver"),
 ("edge-lb-02","10.10.0.12","debian-11","edge","Platform",1,dict(ssh="1:8.4p1-5+deb11u4",glibc="2.31-13+deb11u11",nginx="1.18.0-6"),"resolver"),
 ("web-01","10.20.1.11","ubuntu-22.04","web","Web",1,dict(ssh="1:8.9p1-3ubuntu0.7",glibc="2.35-0ubuntu3.8",nginx="1.18.0-6ubuntu14.4"),""),
 ("web-02","10.20.1.12","ubuntu-22.04","web","Web",1,dict(ssh="1:8.9p1-3ubuntu0.7",glibc="2.35-0ubuntu3.8",nginx="1.18.0-6ubuntu14.4"),""),
 ("web-03","10.20.1.13","ubuntu-22.04","web","Web",1,dict(ssh="1:8.9p1-3ubuntu0.13",glibc="2.35-0ubuntu3.8",nginx="1.18.0-6ubuntu14.4"),""),
 ("web-04","10.20.1.14","ubuntu-24.04","web","Web",1,dict(ssh="1:9.6p1-3ubuntu13.8",glibc="2.39-0ubuntu8.3",sudo="1.9.15p5-3ubuntu5"),""),
 ("media-01","10.20.2.21","ubuntu-20.04","web","Web",1,dict(ssh="1:8.2p1-4ubuntu0.11",glibc="2.31-0ubuntu9.16",sudo="1.8.31-1ubuntu1.5",nginx="1.18.0-0ubuntu1.3"),"mp4"),
 ("media-02","10.20.2.22","ubuntu-20.04","web","Web",1,dict(ssh="1:8.2p1-4ubuntu0.11",glibc="2.31-0ubuntu9.16",sudo="1.8.31-1ubuntu1.5",nginx="1.18.0-0ubuntu1.3"),""),
 ("db-primary-01","10.30.0.10","rhel-9","database","Data",0,dict(ssh="8.7p1-38.el9_4.4",glibc="2.34-100.el9_4.3",sudo="1.9.5p2-10.el9_3"),"sshunread"),
 ("db-replica-01","10.30.0.11","rhel-9","database","Data",0,dict(ssh="8.7p1-34.el9",glibc="2.34-60.el9",sudo="1.9.5p2-9.el9"),"sshunread"),
 ("db-replica-02","10.30.0.12","rhel-9","database","Data",0,dict(ssh="8.7p1-45.el9",glibc="2.34-125.el9_5.1",sudo="1.9.5p2-10.el9_3"),"sshunread"),
 (LONG,"10.40.12.183","debian-12","payments","Payments",0,dict(ssh="1:9.2p1-2+deb12u2",glibc="2.36-9+deb12u1",sudo="1.9.13p3-1+deb12u1"),""),
 ("payments-api-01","10.40.12.21","debian-12","payments","Payments",0,dict(ssh="1:9.2p1-2+deb12u7",glibc="2.36-9+deb12u10",sudo="1.9.13p3-1+deb12u2"),""),
 ("payments-api-02","10.40.12.22","debian-12","payments","Payments",0,dict(ssh="1:9.2p1-2+deb12u7",glibc="2.36-9+deb12u10",sudo="1.9.13p3-1+deb12u2"),""),
 ("build-runner-01","10.50.3.1","ubuntu-24.04","build","Platform",0,dict(ssh="1:9.6p1-3ubuntu13",glibc="2.39-0ubuntu8.3",sudo="1.9.15p5-3ubuntu5"),""),
 ("build-runner-02","10.50.3.2","ubuntu-24.04","build","Platform",0,dict(ssh="1:9.6p1-3ubuntu13.8",glibc="2.39-0ubuntu8.3"),""),
 ("build-runner-03","10.50.3.3","ubuntu-24.04","build","Platform",0,dict(ssh="1:9.6p1-3ubuntu13.8",glibc="2.39-0ubuntu8.3"),""),
 ("registry-01","10.50.3.20","alpine-3.19","build","Platform",0,dict(ssh="9.6_p1-r0",nginx="1.24.0-r15"),""),
 ("git-01","10.50.3.30","debian-12","build","Platform",0,dict(ssh="1:9.2p1-2+deb12u3",glibc="2.36-9+deb12u7",sudo="1.9.13p3-1+deb12u1"),""),
 ("legacy-billing-01","10.60.0.4","rhel-7","legacy","",0,dict(ssh="7.4p1-23.el7_9",glibc="2.17-326.el7_9",sudo="1.8.23-10.el7"),"sshunread"),
 ("legacy-erp-01","10.60.0.9","debian-10","legacy","",0,dict(ssh="1:7.9p1-10+deb10u2",glibc="2.28-10+deb10u1",sudo="1.8.27-1+deb10u2",nginx="1.14.2-2+deb10u3"),""),
 ("reporting-01","10.30.4.2","rhel-8","database","Data",0,dict(ssh="8.0p1-19.el8_8",glibc="2.28-251.el8_10.5",sudo="1.9.5p2-1.el8_9"),"sshunread"),
 ("reporting-02","10.30.4.3","rhel-8","database","Data",0,dict(ssh="8.0p1-26.el8_10",glibc="2.28-251.el8_10.5",sudo="1.9.5p2-1.el8_9"),"sshunread"),
 ("print-gw-01","192.168.8.20","debian-12","office","Workplace",0,dict(ssh="1:9.2p1-2+deb12u5",glibc="2.36-9+deb12u10",cups="1.28.17-3"),"cupsunread"),
 ("print-gw-03","192.168.8.22","ubuntu-22.04","office","Workplace",0,dict(ssh="1:8.9p1-3ubuntu0.13",glibc="2.35-0ubuntu3.8",cups="1.28.15-0ubuntu1.3"),""),
 ("desk-ops-14","192.168.8.114","debian-12","office","Workplace",0,dict(ssh="1:9.2p1-2+deb12u3",glibc="2.36-9+deb12u7",cups="1.28.17-3"),"cupsoff vhkd"),
 ("mail-relay-01","10.10.0.25","debian-12","edge","Platform",1,dict(ssh="1:9.2p1-2+deb12u5",glibc="2.36-9+deb12u10",sudo="1.9.13p3-1+deb12u2"),""),
 ("dns-01","10.10.0.53","debian-13","edge","Platform",0,dict(ssh="1:10.0p1-7",glibc="2.41-12"),""),
 ("dns-02","10.10.0.54","debian-13","edge","Platform",0,dict(ssh="1:10.0p1-7",glibc="2.41-12"),""),
 ("monitor-01","10.10.0.70","debian-12","platform","Platform",0,dict(ssh="1:9.2p1-2+deb12u7",glibc="2.36-9+deb12u10",sudo="1.9.13p3-1+deb12u2"),""),
 ("backup-01","10.70.0.2","rocky-9","platform","Platform",0,dict(ssh="8.7p1-38.el9_4.4",glibc="2.34-100.el9_4.3"),"sshunread"),
 ("vault-01","10.70.0.9","debian-12","platform","Platform",0,dict(ssh="1:9.2p1-2+deb12u7",glibc="2.36-9+deb12u10"),""),
 # not checked. The two with versions have findings from an older good scan
 ("legacy-billing-02","10.60.0.5","rhel-7","legacy","",0,dict(ssh="7.4p1-23.el7_9",glibc="2.17-326.el7_9",sudo="1.8.23-10.el7"),"sshunread"),
 ("edge-lb-03","10.10.0.13","debian-11","edge","Platform",1,dict(ssh="1:8.4p1-5+deb11u3",glibc="2.31-13+deb11u11",nginx="1.18.0-6.1"),"resolver"),
 ("build-runner-07","10.50.3.7","ubuntu-24.04","build","Platform",0,dict(),""),
 ("print-gw-02","192.168.8.21","debian-12","office","Workplace",0,dict(ssh="1:9.2p1-2+deb12u3",glibc="2.36-9+deb12u10",cups="1.28.17-3+deb12u1"),""),
 ("dr-standby-01","10.80.0.10","","platform","Platform",0,dict(),""),
 ("kiosk-lobby-01","192.168.8.90","","office","Workplace",0,dict(),""),
]
WEB = ("shop.example.com","https://shop.example.com","","web","Web",1)
FAIL = {
 "legacy-billing-02": dict(cause="hostkey",text="The host key changed. The login was refused.",raw="ssh host key does not match the known_hosts file",last=dt.datetime(2026,12,16,2,4),act=("Compare the two keys","machine-refused.html")),
 "edge-lb-03": dict(cause="unreachable",text="No answer on port 22 within 15 seconds.",raw="dial tcp 10.10.0.13:22: i/o timeout",last=dt.datetime(2026,12,23,2,1),act=("Check the network path","machine-refused.html")),
 "build-runner-07": dict(cause="unreachable",text="The connection was refused on port 22.",raw="dial tcp 10.50.3.7:22: connect: connection refused",last=dt.datetime(2026,12,24,2,3),act=("Check that sshd runs","machine-refused.html")),
 "print-gw-02": dict(cause="login",text="The machine did not accept the key.",raw="ssh: handshake failed: ssh: unable to authenticate, no supported methods remain",last=dt.datetime(2026,12,20,2,3),act=("Install the key again","machine-new.html")),
 "dr-standby-01": dict(cause="approval",text="Its host key waits for approval since 22 December.",raw="",last=None,act=("Approve the host key","machine-new.html")),
 "kiosk-lobby-01": dict(cause="approval",text="Added on 24 December, the key is not installed yet.",raw="",last=None,act=("Finish adding it","machine-new.html")),
}
REDUCED = {"print-gw-01": dict(since=dt.date(2026,12,24),facts=["kv./etc/cups/cups-browsed.conf"],reason="open /etc/cups/cups-browsed.conf: permission denied"),
 "db-primary-01": dict(since=dt.date(2026,11,30),facts=["sshd"],reason="sshd -T failed: permission denied")}

def facts(name, addr, osk, ver, opt):
    o=OSN[osk]; mgr={"debian":"dpkg","rhel":"rpm","alpine":"apk"}[o[2]]; arch="x86_64" if mgr!="dpkg" else "amd64"
    p={}
    def add(n,v,src): p[n]={"version":v,"source":src,"manager":mgr,"arch":arch}
    if "ssh" in ver:
        if mgr=="dpkg": [add(n,ver["ssh"],"openssh") for n in ("openssh-client","openssh-server","openssh-sftp-server")]
        elif mgr=="rpm": [add(n,ver["ssh"],"openssh") for n in ("openssh","openssh-clients","openssh-server")]
        else: [add(n,ver["ssh"],"openssh") for n in ("openssh","openssh-client-default","openssh-server")]
    if "glibc" in ver: add("libc6" if mgr=="dpkg" else "glibc",ver["glibc"],"glibc")
    if "sudo" in ver: add("sudo",ver["sudo"],"sudo")
    if "nginx" in ver:
        if mgr=="dpkg": add("nginx-common",ver["nginx"],"nginx"); add("nginx-core",ver["nginx"],"nginx")
        else: add("nginx",ver["nginx"],"nginx")
    if "cups" in ver: add("cups-browsed",ver["cups"],"cups-filters"); add("libcupsfilters1",ver["cups"],"cups-filters")
    unk=[]
    f={"target":{"id":name,"transport":"ssh","collected_at":"2026-12-25T05:12:00Z"},"os":{"id":o[0],"version_id":o[1],"family":o[2],"pretty_name":o[3]},"pkg":p}
    main="ssh.service" if mgr=="dpkg" else "sshd.service"
    f["unit"]={u:{"enabled":u==main,"active":u==main} for u in ("ssh.service","sshd.service","ssh.socket","sshd.socket")}
    f["proc"]={"sshd":{"running":True}}
    if "sshunread" in opt: unk.append({"path":"sshd","reason":"sshd -T failed: permission denied"})
    else: f["sshd"]={"port":"22","logingracetime":"0" if "lgt0" in opt else "120","permitrootlogin":"without-password","maxstartups":"10:30:100"}
    f["kv"]={"/etc/ssh/ssh_config":{"include":["/etc/ssh/ssh_config.d/*.conf"],"hashknownhosts":["yes"]}}
    if "vhkd" in opt: f["kv"]["/etc/ssh/ssh_config"]["verifyhostkeydns"]=["ask"]
    if "nginx" in ver:
        d=[{"name":"listen","args":["443","ssl"],"context":"http/server"}]
        if "resolver" in opt: d.append({"name":"resolver","args":["10.10.0.53","valid=30s"],"context":"http"})
        if "mp4" in opt: d.append({"name":"mp4","args":[],"context":"http/server/location"})
        v=ver["nginx"].split("-")[0]; f["nginx"]={"version":v,"modules":["http_ssl_module"],"directives":d}; f["product"]={"nginx":{"version":v}}
    else: f["product"]={}
    if "cups" in ver:
        off="cupsoff" in opt
        f["unit"]["cups-browsed.service"]={"enabled":True,"active":True}
        f["listeners"]=[{"proto":"tcp","address":"0.0.0.0","port":22,"process":"sshd"},{"proto":"udp","address":"0.0.0.0","port":631,"process":"cups-browsed"}]
        if "cupsunread" in opt: unk.append({"path":"kv./etc/cups/cups-browsed.conf","reason":"open /etc/cups/cups-browsed.conf: permission denied"})
        else: f["kv"]["/etc/cups/cups-browsed.conf"]={"browseremoteprotocols":["none"] if off else ["dnssd","cups"]}
    else:
        f["unit"]["cups-browsed.service"]={"enabled":False,"active":False}; f["listeners"]=[{"proto":"tcp","address":"0.0.0.0","port":22,"process":"sshd"}]
    f["unknown"]=unk
    return f

import base64,struct
def fakekey(seed):
    """A public key in the right format that belongs to no private key."""
    raw=hashlib.sha256(seed.encode()).digest(); w=lambda b:struct.pack(">I",len(b))+b
    blob=w(b"ssh-ed25519")+w(raw); return base64.b64encode(blob).decode(),"SHA256:"+base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
def h(s,n): return int(hashlib.sha256(s.encode()).hexdigest(),16)%n
MAIN={"openssh-client":"openssh-server","openssh-clients":"openssh-server","openssh":"openssh-server","openssh-client-default":"openssh-server","libcupsfilters1":"cups-browsed"}
def build():
    ms=[];fs=[]
    for n,a,o,tag,own,net,ver,opt in M:
        m=dict(name=n,addr=a,os=OSN[o][3] if o else "",osk=o,tag=tag,owner=own,net=net,fail=FAIL.get(n),reduced=REDUCED.get(n),how="SSH")
        m["last"]=m["fail"]["last"] if m["fail"] else dt.datetime(2026,12,25,5,12)
        ms.append(m)
        if not ver: continue
        f=facts(n,a,o,ver,opt); fp=f"{W}/facts/{n[:20]}.json"; json.dump(f,open(fp,"w"),indent=1); m["facts"]=f
        for c in CVES:
            r=subprocess.run([f"{REPO}/bin/provaset","eval","--detection",f"{REPO}/content/detections/{c}.json","--facts",fp],capture_output=True,text=True)
            x=json.loads(r.stdout)
            if x["verdict"] in("not_affected","not_applicable"): continue
            x["machine"]=m; x["reviewed_by"]=REVIEWED.get(c); x["det"]=DET[c]; fs.append(x)
    m=dict(name=WEB[0],addr=WEB[1],os="Web address, header only",osk="",tag="web",owner="Web",net=1,fail=None,reduced=None,how="HTTPS",last=dt.datetime(2026,12,25,5,12)); ms.append(m)
    d=DET["CVE-2021-23017"]
    fs.append(dict(id=d["id"],title=d["title"],verdict="potential",basis="remote_banner",severity=d["severity"],priority="high",tier="T1",kev=False,machine=m,det=d,reviewed_by=REVIEWED.get(d["id"]),package="nginx",installed_version="1.18.0",fixed_version="1.20.1",matched_row=dict(id="nginx-upstream",package="nginx",source=dict(name="nginx.org",url="")),evidence=[dict(path="http.header.server",value="nginx/1.18.0")],missing_facts=[]))
    for x in fs:
        k=x["id"]+x["machine"]["name"]
        x["machine"].setdefault("findings",[]).append(x)
        x["days"]=[3,9,16,24,38,61,97][h(k,7)] if x["machine"]["tag"]!="legacy" else 61
        x["first"]=TODAY-dt.timedelta(days=x["days"])
        x["owner"]=x["machine"]["owner"]
        x["state"]="open"
        x["pkgsrc"]=x["matched_row"]["package"] if x.get("matched_row") else {"CVE-2024-6387":"openssh","CVE-2025-26465":"openssh","CVE-2023-4911":"glibc","CVE-2021-3156":"sudo"}.get(x["id"],"")
        x.setdefault("package",x["pkgsrc"]); x.setdefault("installed_version",x["machine"]["facts"]["pkg"].get({"openssh":"openssh-server"}.get(x["pkgsrc"],x["pkgsrc"]),{}).get("version","") if "facts" in x["machine"] else ""); x.setdefault("fixed_version",None)
        x["due"]=None
        if x["verdict"]=="exposed":
            lim=14 if x["kev"] else {"critical":15,"high":30,"medium":90,"low":180}[x["priority"]]
            x["due"]=x["first"]+dt.timedelta(days=lim)
    def g(c,n): return next(x for x in fs if x["id"]==c and x["machine"]["name"]==n)
    # hand-set work state, so that the pages tell one consistent story
    def setd(c,n,days,state="open",**kw):
        x=g(c,n); x["days"]=days; x["first"]=TODAY-dt.timedelta(days=days); x["state"]=state; x.update(kw)
        if x["due"]:
            lim=14 if x["kev"] else {"high":30,"medium":90}[x["priority"]]; x["due"]=x["first"]+dt.timedelta(days=lim)
    g_=lambda c:[x for x in fs if x["id"]==c]
    setd("CVE-2024-6387",LONG,23); setd("CVE-2023-4911",LONG,6); setd("CVE-2025-26465",LONG,23)
    setd("CVE-2024-6387","bastion-01",16); setd("CVE-2024-6387","bastion-02",16)
    return ms,fs
if __name__=="__main__":
    ms,fs=build()
    from collections import Counter
    print(len(ms),"machines",len(fs),"findings",Counter(x["verdict"] for x in fs))
    for x in fs: print(x["id"],x["machine"]["name"][:24],x["verdict"],x["priority"],x.get("package"),x.get("installed_version"),"->",x.get("fixed_version"),x["kev"],x["days"],x["due"],[ (m if isinstance(m,str) else m.get("path")) for m in x.get("missing_facts") or []])
