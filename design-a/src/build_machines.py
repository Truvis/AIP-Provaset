# The machines: the list, and the five pages of one machine. Runs inside of build.py.
order=sorted(D.MACH,key=lambda m:(m['at'] is not None,WORST.index(m) if m in WORST else 0))
has=[sum(1 for m in D.MACH if m['s'][k]) for k in range(5)]
def mrow(m,pick=True):
    ok=m['at'] is not None
    return f'''<tr data-name="{m['name']}" data-sev="{' '.join(str(k) for k,v in enumerate(m['s']) if v) if ok else 'x'}" data-team="{E(m['team'])}" data-sys="{'win' if 'Win' in m['system'] else 'lin' if re.match('Deb|Ubu|RHEL',m['system']) else 'dev'}" data-find="{E(' '.join([m['name'],m['addr'],m['system'],m['team']]))}"><td class="pick"><label><input type="checkbox" name="machine" value="{m['name']}" data-pick><span class="sr">Select {m['name']}</span></label></td><td class="wide"><div class="mi">{i(m['icon'])}<a class="row" href="{MF(m['name'])}">{m['name']}</a></div></td><td class="mono">{m['addr']}</td><td>{m['system']}</td><td class="sc">{scale(m['s']) if ok else '<span class="pill">Not scanned</span>'}</td><td class="right2">{'Today, '+m['at'] if ok else 'Login refused'}</td><td class="hp">{m['team']}</td></tr>'''
def mtable(rows,counts,href,flt='',x=0):
    ch=chips(counts,href,'Machines with')
    if x: ch=ch[:-6]+f'<a class="chip" href="{href}?sev=x" data-sev="x"><i class="sq x"></i>Not scanned <b>{x}</b></a></div>'
    allb='<label><input type="checkbox" data-pick-all class="js"><span class="sr">Select all</span></label>'
    t=table(['pick','x','ip','sys','sc2','last2','own'],[allb,'Machine','Address','System','Severity','Last scan','Owner'],rows,'mt')
    return f'''<section class="card" data-list="rows" data-size="25">{tool(href,ch,flt)}<form method="get" action="scan-new.html">{t}<div class="pickbar" data-pickbar><b data-pick-n>Selected machines</b><button class="btn main small" type="submit" data-pick-go>{i("scans")}<span>Scan</span></button><button class="btn small" type="submit" formaction="machine-many.html">{i("edit")}Edit</button><button class="btn small js" type="button" data-pick-no>Clear</button></div></form>{EMPTY}</section>'''
mf=filt([('sys','System',[('lin','Linux'),('win','Windows'),('dev','Network and hosts')]),('team','Owner',[(x,x) for x in ['Platform','Web','Data','Office IT','Network']])])
EST=['data/estate.js']
ADDBTN=btn('Add a machine','plus','add.html')
page('machines.html','Machines','machines.html',head('Machines','12 machines, 11 scanned today',ADDBTN+btn('New scan','scans','scan-new.html',main=True))+mtable([mrow(m) for m in order],has,'machines.html',mf,1),EST)

# ---------- 5 one machine. RUN is the only source for Software and for Services: name, package, version, what it does, since, user, ports
PV={p:v for p,v,_ in D.PKG}; v0=lambda p:PV[p]
RUN={'log-01':[('Linux kernel','linux-image-6.12.90+deb13-amd64','6.12.90-2','','2 December','',[]),('OpenSSH server','openssh-server','1:10.0p1-7+deb13u4','Lets people log in','2 December','root',[('22','tcp','net')]),('Vector','vector','0.56.0-1','Collects logs','19 December','vector',[('8088','tcp','net'),('8686','tcp','self')]),('chrony','chrony',v0('chrony'),'Keeps the time','2 December','_chrony',[('323','udp','self')]),('Docker engine','docker-ce','5:29.1.3-1~debian.13~trixie','Runs the containers','2 December','root',[]),('containerd','containerd.io','2.2.1-1~debian.13~trixie','Runs the containers for Docker','2 December','root',[]),('QEMU guest agent','qemu-guest-agent',v0('qemu-guest-agent'),'Talks to the virtual machine host','2 December','root',[]),('systemd','systemd','257.13-1~deb13u1','Starts and watches the services','2 December','root',[]),('cron','cron',v0('cron'),'Starts jobs by the clock','2 December','root',[]),('D-Bus','dbus',v0('dbus'),'Messages between programs','2 December','messagebus',[]),('udev','udev',v0('udev'),'Finds devices','2 December','root',[])]}
OLD_RUN={('log-01','docker-ce'):'29.1.2 still runs'}
SSHU='1:9.6p1-3ubuntu13.20'
RUN.update({
 'web-01':[('nginx','nginx','1.24.0-2ubuntu7.21','The shop','8 December','www-data',[('443','tcp','inet'),('80','tcp','inet')]),('Redis','redis-server','5:7.0.15-1ubuntu0.24.04.6','Data of the shop','8 December','redis',[('6379','tcp','net')]),('OpenSSH server','openssh-server',SSHU,'Lets people log in','8 December','root',[('22','tcp','net')])],
 'web-02':[('nginx','nginx','1.24.0-2ubuntu7.21','The site','8 December','www-data',[('443','tcp','inet'),('80','tcp','inet')]),('OpenSSH server','openssh-server',SSHU,'Lets people log in','8 December','root',[('22','tcp','net')])],
 'db-01':[('PostgreSQL','postgresql16-server','16.14','Data of the shop','14 November','postgres',[('5432','tcp','net')]),('OpenSSH server','openssh-server','8.7p1-43.el9','Lets people log in','14 November','root',[('22','tcp','net')])],
 'app-01':[('OpenSSH server','openssh-server','1:9.2p1-2+deb12u2','Lets people log in','30 November','root',[('22','tcp','net')]),('rsync','rsync','3.2.7-1+deb12u6','Offers folders','30 November','root',[('873','tcp','net')])],
 'app-02':[('Apache Tomcat','','9.0.80','Runs the web programs','30 November','tomcat',[('8080','tcp','net')]),('Java','openjdk-17-jre-headless','17.0.20','Runs Tomcat','30 November','tomcat',[]),('OpenSSH server','openssh-server','1:9.2p1-2+deb12u2','Lets people log in','30 November','root',[('22','tcp','net')])],
 'files-01':[('Windows Server 2022','','November 2026','','14 November','',[]),('File sharing (SMB)','','10.0.20348','Shares folders','14 November','SYSTEM',[('445','tcp','net')]),('Remote Desktop','','10.0.20348','Lets people log in','14 November','NETWORK SERVICE',[('3389','tcp','net')])],
 'dc-01':[('Windows Server 2022','','November 2026','','14 November','',[]),('Active Directory (LDAP)','','10.0.20348','Accounts of the domain','14 November','SYSTEM',[('389','tcp','net')]),('Kerberos','','10.0.20348','Logins of the domain','14 November','SYSTEM',[('88','tcp','net')]),('DNS server','','10.0.20348','Names of the domain','14 November','SYSTEM',[('53','udp','all')]),('Print Spooler','','10.0.20348','Prints','14 November','SYSTEM',[])],
 'pc-17':[('Windows 11','','November 2026','','21 December','',[]),('Remote Desktop','','10.0.26100','Lets people log in','21 December','NETWORK SERVICE',[('3389','tcp','all')])],
 'fw-01':[('FortiOS','','7.4.2','','18 March','',[]),('SSL VPN','','7.4.2','Lets people in from outside','18 March','root',[('443','tcp','inet')]),('Administration page','','7.4.2','Settings of the firewall','18 March','root',[('8443','tcp','inet')])],
 'vm-host-01':[('ESXi','','8.0 Update 2b','','2 June','',[]),('Host client','','8.0 Update 2b','Settings of the host','2 June','root',[('443','tcp','net')]),('OpenSSH server','','9.3p1','Lets people log in','2 June','root',[('22','tcp','net')])],
 'backup-01':[]})
PKGKEY={'log-01':{t.get('pkg'):t for t in D.of('log-01') if t.get('pkg')},'web-01':{'nginx':by['nginx']},'web-02':{'nginx':by['nginx']},'db-01':{'postgresql16-server':by['postgresql'],'openssh-server':by['openssh-rhel']},'app-01':{'openssh-server':by['openssh-signal-handler'],'rsync':by['rsync']},'app-02':{'Apache Tomcat':by['tomcat'],'openjdk-17-jre-headless':by['java-17'],'openssh-server':by['openssh-signal-handler']},'files-01':{'Windows Server 2022':by['windows-server-2022']},'dc-01':{'Windows Server 2022':by['windows-server-2022']},'pc-17':{'Windows 11':by['windows-11']},'fw-01':{'FortiOS':by['fortios-ssl-vpn']},'vm-host-01':{'ESXi':by['esxi']}}
PKGKEY['log-01']['linux-image-6.12.90+deb13-amd64']=by['linux-kernel']
MORE={'web-01':[('sudo','1.9.15p5-3ubuntu5','sudo-chroot',1),('libssl3t64','3.0.13-0ubuntu3.16','openssl-ubuntu',1),('python3.12','3.12.3-1ubuntu0.18','python-ubuntu',1),('curl','8.5.0-2ubuntu10.15','curl-ubuntu',0),('libxml2','2.9.14+dfsg-1.3ubuntu3.9','libxml2-ubuntu',0),('vim','2:9.1.0016-1ubuntu7.20','vim-ubuntu',0)],'app-01':[('libc6','2.36-9+deb12u14','glibc-deb12',1),('libkrb5-3','1.20.1-2+deb12u3','krb5-deb12',1),('systemd','252.38-1~deb12u1','systemd-deb12',1)],'files-01':[('.NET 8 runtime','8.0.27','dotnet',1)],'pc-17':[('7-Zip','23.01','7zip',1),('Notepad++','8.6.4','notepad',1)]}
MORE['web-02']=MORE['web-01'][:5]; MORE['app-02']=MORE['app-01']
LIBS={D.BIN.get(x,x) for x in 'glibc openssl krb5 expat libgcrypt20 gnutls28 pam glib2.0 sqlite3 p11-kit'.split()}
def soft(n): # [(name, package, version, words, since, thing)] in use, then not in use
    K=PKGKEY.get(n,{}); run=[(a,p,v,c,'since '+s,K.get(p) or K.get(a)) for a,p,v,c,s,u,_ in RUN[n]]
    if n=='log-01':
        names={r[1] for r in run}; o=lambda p:(K[p[0]]['sev'] if p[0] in K else 9,p[0]); d=lambda p:(lambda x:x[:1].upper()+x[1:])(re.sub(r'\s+-+\s+',', ',p[2]))
        rest=sorted([p for p in D.PKG if p[0] not in names],key=o)
        run+=[(p[0],p[0],p[1],d(p),'',K.get(p[0])) for p in rest if p[0] in LIBS]; off=[(p[0],p[0],p[1],d(p),'',K.get(p[0])) for p in rest if p[0] not in LIBS]
    else:
        run+=[(a,a,v,'','',by[k]) for a,v,k,u in MORE.get(n,[]) if u]; off=[(a,a,v,'','',by[k]) for a,v,k,u in MORE.get(n,[]) if not u]
    return run,off
OLDT='<div class="t2 sans">%s</div>'; ONU='<span class="use">'+i('a-yes')+'%s</span>'; OFFU='<span class="use off">'+i('a-off')+'Not in use</span>'
def software(m):
    RST=f' <span class="mark">{i("restart")}Restart needed</span>'
    n=m['name']; run,off=soft(n)
    def cn(t):
        c=len(t['cves']); u=t['use'][0] if t['use'] else 0
        return 'No more updates' if not c else f'{n_(u)} of {n_(c)} CVEs' if 0<u<c else f'{n_(c)} CVE{"" if c==1 else "s"}'
    def vul(t): return f'<a class="row" href="v-{t["key"]}.html">{sev(t["sev"])}</a> <span class="q">{cn(t)}</span>' if t else '<span class="none">None</span>'
    def tr(r,on):
        a,p,v,c,s,t=r; old=OLD_RUN.get((n,p))
        return f'<tr data-run="{on}" data-vul="{1 if t else 0}" data-find="{E(" ".join(r[:4])+" "+" ".join(x[0] for q in RUN[n] if q[1]==p for x in q[6]))}"><td class="wide"><b>{E(a)}</b>{RST if old else ""}{f"<div class=t2><span>{E(c)}</span></div>" if c else ""}</td><td class="mono ct">{E(v)}{OLDT%old if old else ""}</td><td>{ONU%(s[:1].upper()+s[1:] or 'In use') if on else OFFU}</td><td class="right vu">{vul(t)}</td></tr>'
    ff=filt([('run','In use',[('1','In use'),('0','Not in use')]),('vul','Vulnerabilities',[('1','With vulnerabilities'),('0','Without')])])
    return len(run)+len(off),f'''<section class="card" data-list="rows" data-size="25">{tool(MF(n,'software'),'',ff,'Find in this list')}<table class="st"><colgroup><col><col class="c-ver"><col class="c-use"><col class="c-vu"></colgroup><thead><tr><th>Software</th><th>Version</th><th>In use</th><th>Vulnerabilities</th></tr></thead><tbody><tr class="grp"><td colspan="4">In use now<span class="n">{len(run)}</span></td></tr>{''.join(tr(r,1) for r in run)}{f'<tr class="grp"><td colspan="4">Not in use<span class="n">{len(off)}</span></td></tr>'+''.join(tr(r,0) for r in off) if off else ''}</tbody></table>{EMPTY}{foot(25,len(run)+len(off),MF(n,'software')+'?page=2')}</section>'''
NOTHING=f'<section class="card"><div class="empty"><span>Nothing read yet</span><a class="btn small" href="settings-logins.html">Fix the login</a></div></section>'
def ports(n): return [(p,pr,r,a,v,u) for a,_,v,_,_,u,ps in RUN[n] for p,pr,r in ps]
def noport(n): return [(a,v,u) for a,_,v,_,_,u,ps in RUN[n] if not ps and u]
OLDN={('log-01','Docker engine')}
def services(m):
    RSTN=f' <span class="mark">{i("restart")}Restart needed</span>'
    n=m['name']; P=ports(n); N=noport(n)
    if not P: return 0,NOTHING
    P.sort(key=lambda x:(['inet','net','all','self'].index(x[2]),int(x[0])))
    rows=''.join(f'''<tr data-reach="{r}" data-find="{E(' '.join([a,v,p,u]))}"><td><span class="port">{p}<small>{pr}</small></span></td><td class="wide"><b>{E(a)}</b></td><td class="mono ct">{E(v)}</td><td><span class="reach r-{r}">{i(REACH[r][0])}{REACH[r][1]}</span></td><td class="hp mono">{E(u)}</td></tr>''' for p,pr,r,a,v,u in P)
    ff=filt([('reach','Who can reach it',[(k,x[1]) for k,x in REACH.items()])])
    t=f'''<section class="card" data-list="rows" data-size="25">{tool(MF(n,'services'),'',ff)}<table class="st"><colgroup><col class="c-port"><col><col class="c-ver"><col class="c-reach"><col class="c-user"></colgroup><thead><tr><th>Port</th><th>Program</th><th>Version</th><th>Who can reach it</th><th>User</th></tr></thead><tbody>{rows}</tbody></table>{EMPTY}</section>'''
    if N: t+=plain('Without a port',f'<table class="st"><colgroup><col><col class="c-ver2"><col class="c-user"></colgroup><thead class="sr"><tr><th>Program</th><th>Version</th><th>User</th></tr></thead><tbody>'+''.join(f'<tr><td class="wide">{E(a)}{RSTN if (n,a) in OLDN else ""}</td><td class="mono ct">{E(v)}</td><td class="mono">{E(u)}</td></tr>' for a,v,u in N)+'</tbody></table>',n=len(N))
    return len(P)+len(N),'<div class="grid">'+t+'</div>'
EXTRA={'log-01':[(D.d_(12,8),'box','docker-ce updated','29.1.2 to 29.1.3, restart needed',''),(D.d_(12,19),'box','Vector updated','0.55.0 to 0.56.0',''),(D.d_(12,19),'net','Port 8686 opened','Vector, only this machine',''),(D.d_(12,21),'update','Update for the Linux kernel is there','6.12.122','linux-kernel')]}
def history(m):
    n=m['name']; days={}; add=lambda d,tm,ic,a,b,l:days.setdefault(d,[]).append((tm,ic,a,b,l))
    f=D.FIRSTSCAN[n]; run,off=soft(n); ns=lambda p:f'{n_(len(p))} packages, ' if n=='log-01' else ''
    if not m['at']:
        for d in (D.TODAY,D.TODAY-D.D.timedelta(1),D.TODAY-D.D.timedelta(2)): add(d,'05:00','no-read','Not scanned','Login refused, the key is not accepted','scan')
    else:
        dd={t['fd'] for t in m['things']}|{t['closed'] for t in m['things'] if t['closed']}|{x[0] for x in EXTRA.get(n,[])}|{D.TODAY,D.TODAY-D.D.timedelta(1)}
        for d in dd:
            new=D.newon(d,n); fx=D.fixon(d,n); first=d==f.date(); tm=f.strftime('%H:%M') if first else m['at']
            w=', '.join(x for x in [f'{len(new)} new' if new else '',f'{len(fx)} fixed' if fx else ''] if x) or 'No change'
            if first: add(d,tm,'scans','First scan',(ns(D.PKG))+f'{len(new)} found','J. Hale' if n not in D.ADDBY else D.PEOPLE[D.ADDBY[n]])
            else: add(d,tm,'scans','Scanned',w,'scan')
            for t in fx: add(d,tm,'check','Fixed: '+t['title'],'',t['key'])
            if len(new)<=4:
                for t in new: add(d,tm,'vuln','New: '+t['title'],'' if t['todo'] or not t['live'] else 'No update yet',t['key'])
            for x in EXTRA.get(n,[]):
                if x[0]==d: add(d,tm,*x[1:])
    a=D.ADDED[n]; add(a.date(),a.strftime('%H:%M'),'plus',f'Added by {D.PEOPLE[D.ADDBY.get(n,"JH")]}','','')
    out=''
    for d in sorted(days,reverse=True):
        lab='Today' if d==D.TODAY else d.strftime('%A, %-d %B')
        out+=f'<div class="day"><h3>{lab}</h3><ul>'+''.join(f'<li><time>{tm}</time>{i(ic)}<span><b>{E(x)}</b>{f" <span class=v2>{E(y)}</span>" if y else ""}</span><span class="v2">'+(f'<a href="v-{l}.html">Open</a>' if l in by else '<a href="scan-last.html">Nightly scan</a>' if l=='scan' and d==D.TODAY else 'Nightly scan' if l=='scan' else E(l))+'</span></li>' for tm,ic,x,y,l in days[d])+'</ul></div>'
    return f'<section class="hist">{out}</section>'
SW={}; CONT={'log-01':4}
TABS=[('','Vulnerabilities'),('software','Software'),('services','Services<span class="xt"> and ports</span>'),('history','History')]
def mpage(m,name,tab,body,counts,scripts=(),sub='',file='',links=None):
    n=m['name']; ok=m['at'] is not None; L=links or {a:MF(n,a) for a,_ in TABS}
    wt=f'<span class="w8"><span class="v">{m["wait"]}</span><span class="bar"></span><span class="l">Wait for Debian</span></span>' if m['wait'] else ''
    tot5=mid(m['s'],wt) if ok else '<span class="pill lg">Not scanned</span>'
    facts=[[m['system'],f'<span class="mono">{m["addr"]}</span>','Owner: '+m['team']],['Scanned today, '+m['at'] if ok else 'Login refused today, 05:00']+([f'{CONT[n]} containers, not scanned'] if n in CONT else [])]
    t=''.join(f'<a href="{L[a]}"{" aria-current=page" if a==tab else ""}>{b}{f" <span class=c>{counts[a]}</span>" if counts.get(a) and ok else ""}</a>' for a,b in TABS)
    b=f'''{back('machines.html','Machines')}<header class="mh"><div class="who"><span class="tile">{i(m['icon'])}</span><div><h1>{n}</h1>{''.join('<p class="fl">'+''.join(f'<span>{x}</span>' for x in l)+'</p>' for l in facts)}</div></div>{tot5}<div class="acts"><a class="btn sq-b" href="{MF(n,'edit')}" aria-label="Edit {n}">{i('edit')}<span class="nojs">Edit</span></a>{btn('Scan now','scans','scan-running.html?new='+n,main=True)}</div></header><nav class="tabs" aria-label="{n}">{t}</nav>{body}'''
    page(file or MF(n,tab),name,'machines.html',b,scripts)
for m in D.MACH:
    ok=m['at'] is not None; n=m['name']; tot,sw_=software(m) if ok else (0,NOTHING); sn,sv=services(m); SW[n]=tot
    cn={'':sum(m['s'])+m['wait'],'software':tot,'services':sn}
    mpage(m,n,'',vtable(m['things'],MF(n),n) if ok else NOTHING,cn,IDX if ok else [])
    mpage(m,n+', software','software',sw_,cn); mpage(m,n+', services','services',sv,cn); mpage(m,n+', history','history',history(m),cn)
    kind={'win':'Windows','fw-01':'Network device','vm-host-01':'VMware'}.get('win' if 'Win' in m['system'] else n,'Linux')
    login={'Linux':'provaset-linux','Windows':'svc-provaset','VMware':'readonly-esxi','Network device':'api-firewall'}[kind]
    form=fld('mn','Name',inp('mn',n))+fld('ma','Address',inp('ma',m['addr']))+'<div class="two-f">'+fld('mo','Owner',sel('mo',['Platform','Web','Data','Office IT','Network'],m['team']))+fld('ml','Login',sel('ml',['provaset-linux','svc-provaset','readonly-esxi','api-firewall'],login))+'</div>'+fld('mt','Tags',inp('mt','shop, internet' if n.startswith('web') else ''))+fld('mw','Note','<textarea id="mw" name="mw" rows="2"></textarea>')+f'<label class="ck">{sw("Scan this machine")}Scan this machine</label>'
    page(MF(n,'edit'),'Edit '+n,'machines.html',panel_page('Edit '+n,form,btn('Save',main=True)+btn('Remove '+n,'trash',MF(n,'remove') if n=='app-02' else 'm-app-02-remove.html'),MF(n),n,MF(n)))
page('m-app-02-remove.html','Remove app-02','machines.html',panel_page('Remove app-02',f'<p>Its {sum(at["app-02"]["s"])} open vulnerabilities and its history go too. Reports that exist stay.</p>'+cmd('sudo userdel provaset && sudo rm -r /home/provaset')+'<p class="q">Run this on app-02 to take the login away.</p>',btn('Remove',main=True)+btn('Cancel',href=MF('app-02')),MF('app-02'),'app-02',MF('app-02')))
page('machine-many.html','Edit 2 machines','machines.html',panel_page('Edit 2 machines','<p class="tokens"><span class="tok">web-01</span><span class="tok">web-02</span></p>'+fld('mo','Owner',sel('mo',['Do not change','Platform','Web','Data','Office IT','Network'],'Do not change'))+fld('ml','Login',sel('ml',['Do not change','provaset-linux','svc-provaset'],'Do not change'))+fld('mt','Add tags',inp('mt'))+fld('mp','Scans',sel('mp',['Do not change','Scan','Pause'],'Do not change')),btn('Save',main=True)+btn('Cancel',href='machines.html'),'machines.html','Machines','machines.html'))
