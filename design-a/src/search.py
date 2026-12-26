# The one search: a page with everything that fits, and a page for the number of a CVE. Runs inside of build.py.
IDX_=[] # [group, title, text beside it, address, icon, words, answer]
G=['Vulnerabilities','Machines','Programs','Ports','Reports','Settings']
for t in D.TODO+D.WAIT: IDX_.append([0,t['title'],', '.join(t['on']),f'v-{t["key"]}.html',"vuln",(t['title']+' '+t['fix']+' '+t.get('pkg','')+' '+t['key']).lower(),t['ans'],t['sev']])
for m in D.MACH: IDX_.append([1,m['name'],f'{m["system"]}, {m["addr"]}',MF(m['name']),m['icon'],f'{m["name"]} {m["system"]} {m["addr"]} {m["team"]}'.lower(),None,None])
prog={}
for m in D.MACH:
    if not m['at']: continue
    run,off=soft(m['name'])
    for u,l in ((1,run),(0,off)):
        for r in l: prog.setdefault(r[0]+'|'+(r[1] if r[1]!=r[0] else ''),[]).append((m['name'],r[2],u))
for k,l in prog.items():
    a,p=k.split('|'); one=len(l)==1; IDX_.append([2,a,f'{l[0][1]} on {l[0][0]}' if one else f'on {len(l)} machines',MF(l[0][0],'software')+'?in='+(p or a).replace(' ','+'),'box',(a+' '+p).lower(),None,None])
pt={}
for m in D.MACH:
    for p,pr,r,a,v,u in ports(m['name']): pt.setdefault((p,pr),[]).append((m['name'],a,r))
for (p,pr),l in sorted(pt.items(),key=lambda x:int(x[0][0])): IDX_.append([3,f'{p} {pr}',', '.join(dict.fromkeys(a for _,a,_ in l))+(f' on {l[0][0]}' if len(l)==1 else f' on {len(l)} machines'),MF(l[0][0],'services'),'net',f'{p} {pr} port '+' '.join(a for _,a,_ in l).lower(),None,None])
for a,d in [('Management summary','1 December 2026'),('Work list, team Web','18 December 2026'),('Proof of fixes, November','30 November 2026')]: IDX_.append([4,a,d,'reports.html','reports',('report '+a).lower(),None,None])
MW={'discovery':'network addresses find machines','logins':'ssh key password account host key credential','users':'person role team','content':'detection update version checks review sources attack data','due':'late days','notify':'mail chat ticket message','reports':'logo brand','api':'token wall screen program','look':'dark light theme colour','logs':'log problem console','audit':'history who did what','about':'licence backup version'}
for a,t,ic in SET: IDX_.append([5,t,'',f'settings-{a}.html',ic,(t+' '+MW[a]).lower(),None,None])
IDX_.append([5,'Your account','','account.html','user','password one-time code sign out account',None,None]); IDX_.append([5,'Stop all scans','','stop.html','stop','stop all scans end',None,None])
open(f'{OUT}/data/search.js','w').write('/* Sample: what the search can find. [group, title, beside it, address, icon, words, answer, severity] */\nwindow.PV_FIND='+json.dumps(IDX_,separators=(',',':'),ensure_ascii=False)+';\nwindow.PV_GROUPS='+json.dumps(G)+';\n')
def hits(q): return [x for x in IDX_ if all(w in x[5] for w in q.lower().split())]
def results(q):
    out=''
    for g,name in enumerate(G):
        L=[x for x in hits(q) if x[0]==g]
        if not L: continue
        out+=f'<section class="plain"><div class="ph"><h2>{name} <span class="n">{len(L)}</span></h2></div><ul class="hits">'+''.join(f'<li>{sev(x[7]) if x[7] is not None else i(x[4])}<a class="row" href="{E(x[3])}">{E(x[1])}</a><span class="q">{E(x[2])}</span>{ans(x[6]) if x[6] is not None else ""}</li>' for x in L[:8])+'</ul></section>'
    return out
FJ=['data/search.js','data/cves.js','search.js']
page('search.html','Search','',head('<span data-q>openssh</span>',f'<span data-n>{len(hits("openssh"))} results</span>')+f'<div class="grid wide-g" data-results>{results("openssh")}</div>',FJ,q='openssh')
# ---------- one CVE: every machine, and why it has the flaw or not
def cvepage(file,cve,title,s,rows,note='',link=''):
    N=['Has it','Not known','Does not have it']; body=''
    for g,n in enumerate(N):
        L=[r for r in rows if r[1]==g]
        if L: body+=f'<tr class="grp"><td colspan="3">{n}<span class="n">{len(L)}</span></td></tr>'+''.join(f'<tr><td class="wide"><div class="mi">{i(at[m]["icon"])}<div><a class="row" href="{href or MF(m)}">{m}</a><div class="t2"><span>{at[m]["system"]}</span></div></div></div></td><td>{ans(a) if a is not None else ""}</td><td class="ct">{code(w)}</td></tr>' for m,_,a,w,href in L)
    n=sum(1 for r in rows if r[1]==0); u=sum(1 for r in rows if r[1]==1)
    sub=(f'{pl(n,"machine has","machines have")} it' if n else 'No machine is known to have it')+(f', {u} not known' if u else '')
    page(file,cve,'vulnerabilities.html',f'''{back('vulnerabilities.html','Vulnerabilities')}<header class="vh"><div class="tags">{sev(s) if s is not None else ''}<a class="cisa" href="https://www.cve.org/CVERecord?id={cve}" target="_blank" rel="noopener">cve.org{i('external')}</a></div><h1 data-cve>{cve}</h1><p>{E(title)}</p></header><section class="card"><div class="ch"><h2>{sub}</h2>{link}</div>{table(['x','an','w50'],['Machine','Applies','Why'],[],'t-cve',body) if n else table(['x','w50'],['Machine','Why'],[],'t-cve',body.replace('<td></td>','').replace('colspan="3"','colspan="2"'))}</section>''',FJ,q=cve)
NOSSH='OpenSSH is not installed'
cvepage('cve-2024-6387.html','CVE-2024-6387','sshd can be taken over by an attacker who keeps opening connections. No account is needed.',1,[('app-01',0,0,'`LoginGraceTime 120`','v-openssh-signal-handler.html#on-app-01'),('app-02',0,1,'`LoginGraceTime 0` stands in the way','v-openssh-signal-handler.html#on-app-02'),('backup-01',1,None,'Not scanned, login refused',''),('log-01',2,None,'`1:10.0p1-7+deb13u4` has the fix',''),('web-01',2,None,'`1:9.6p1-3ubuntu13.20` has the fix',''),('web-02',2,None,'`1:9.6p1-3ubuntu13.20` has the fix',''),('db-01',2,None,'`8.7p1-43.el9` has the fix',''),('vm-host-01',2,None,'Update 2b has the fix','')]+[(m,2,None,NOSSH,'') for m in ('files-01','dc-01','pc-17','fw-01')],link='<span class="mla"></span>'+btn('Make a report','reports','reports.html',small=True)+btn('Open the fix','','v-openssh-signal-handler.html',small=True))
cvepage('cve-2021-44228.html','CVE-2021-44228','Log4j runs code that a message in a log asks for.',0,[('backup-01',1,None,'Not scanned, login refused',''),('app-02',2,None,'No `log4j-core` in the 3 web programs','')]+[(m,2,None,'Log4j is not installed','') for m in ('log-01','web-01','web-02','db-01','app-01','files-01','dc-01','pc-17','fw-01','vm-host-01')])
page('cve-no-data.html','CVE-2026-199999','vulnerabilities.html',f'''{back('vulnerabilities.html','Vulnerabilities')}<header class="vh"><div class="tags"><a class="cisa" href="https://www.cve.org/CVERecord?id=CVE-2026-199999" target="_blank" rel="noopener">cve.org{i('external')}</a></div><h1 data-cve>CVE-2026-199999</h1></header><section class="card start"><span class="tile">{i('question')}</span><h2>Nobody knows yet</h2><p>There is no data about this number, so Provaset cannot say which machine has it.</p><div class="acts">{btn('Tell me when there is','inbox',say='You get a message')}</div></section>''',FJ,q='CVE-2026-199999')
