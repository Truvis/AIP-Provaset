# The real first days: no machine, the first scan, and one machine where everything waits for the maker. Runs inside of build.py.
import copy
def many(c): return f'has {"a known flaw" if c==1 else str(c)+" known flaws"}'
def day1():
    L=[t for t in D.WAIT]; need=1178-sum(len(t['cves']) for t in L); src=[i_ for i_ in D.RAW['src']['dpkg'] if i_ in D.RAW['cve']]
    dc=[]
    for i_ in src:
        v=D.RAW['cve'][i_]; s=max(v['s']) if v['s'] else 0; dc.append([i_,D.short(v['t'] or v['d']),D.rate(s),s,2,0,0,'',''])
    ker=[copy.copy(r) for r in K['cves'] if not r[5]][:need-len(dc)]
    def mk(key,title,cves,have,pkg,desc):
        u=[sum(1 for r in cves if r[4]==k) for k in range(4)]; on=[r[2] for r in cves if r[4] in(0,3)]; w=min(r[2] for r in cves); sv=min(on) if on else min(w+1,3)
        return dict(key=key,sev=sv,title=title,kind='none',fix='No update from Debian yet',on=['log-01'],cves=cves,who='',st='Open',desc=desc,cmd='',steps=[],link=None,have=have,why='',restart='',pkg=pkg,fd=D.d_(12,26) if key=='linux-kernel' else D.d_(12,4),avail=None,closed=None,by='',net=0,use=u,ans=0 if u[0] else 3 if u[3] else 1 if u[1] else 2,att=0,sevwhy='',live=True,todo=False,wait=True,dd=None,due='',late=0,ft=D.t_(D.d_(12,26),'05:06') if key=='linux-kernel' else D.t_(D.d_(12,4),'14:22'),taken=None)
    kt=mk('linux-kernel',f'Linux kernel {many(len(ker))}',ker,'6.12.122','linux-image-amd64','')
    dt=mk('log-dpkg',f'dpkg {many(len(dc))}',dc,D.TRX['dpkg'][0],'dpkg','')
    A.C['log-dpkg']=[A.Y('Debian has no fix yet','`%s`'%dt['have']),A.U('Somebody uses it','Not running, last opened today, 04:30')]
    L=[kt,dt]+L; L.sort(key=lambda t:(t['sev'],[0,3,1,2].index(t['ans']),-t['use'][0],-len(t['cves']),t['title'])); return L
W1=day1(); CV1=sum(len(t['cves']) for t in W1); AP1=sum(t['use'][0] for t in W1); UN1=sum(t['use'][3] for t in W1); assert (len(W1),CV1)==(52,1178)
NAV1={'index.html':'first.html','machines.html':'first-machines.html','vulnerabilities.html':'first-vulnerabilities.html','scans.html':'first-scans.html','reports.html':'reports.html'}
MAP1={'linux-kernel':'first-kernel.html','log-dpkg':'first-dpkg.html'}
def fix1(h):
    for k,v in MAP1.items(): h=h.replace(f'href="v-{k}.html',f'href="{v}')
    return h.replace('href="m-log-01.html"','href="first-machine.html"').replace('href="m-log-01-software.html"','href="first-machine-software.html"').replace('href="m-log-01-services.html"','href="first-machine-services.html"').replace('href="m-log-01-history.html"','href="first-machine-history.html"')
sv1=[sum(1 for t in W1 if t['sev']==k) for k in range(5)]
WF=filt([('ans','Applies',[('0','Yes'),('3','Not checked'),('1','Protected'),('2','Not in use')])])
def waitlist(href,m=None): return f'<section class="card" data-list="rows" data-size="25">{tool(href,chips(sv1,href),WF)}{fold(W1,m,True).replace("<tr data-key","<tr data-key")}{EMPTY}{foot(25,len(W1),href+"?page=2")}</section>'
run,off=soft('log-01'); facts1=[('System','Debian 13'),('Kernel','<span class="mono">6.12.122</span>'),('Software','<a href="first-machine-software.html">363 packages</a>'),('Ports','<a href="first-machine-services.html">4 open</a>'),('Containers','4, not scanned')]
runs1=[r for r in RUN['log-01'] if r[6]]+[r for r in RUN['log-01'] if not r[6] and r[1]!='linux-image-6.12.90+deb13-amd64']
def reach1(ps): # the widest of its ports
    ps=sorted(ps,key=lambda x:['inet','net','all','self'].index(x[2]))[:1]
    return ''.join(f'<span class="reach r-{r}">{i(REACH[r][0])}{REACH[r][1]}</span>' for r in sorted({r for _,_,r in ps},key=['inet','net','all','self'].index)[:1]) or '<span class="none">No port</span>'
rt=table(['x','w260','w120','w260','w120'],['Program','Version','Port','Who can reach it','~Since'],[f'<tr><td class="wide"><b>{E(a)}</b></td><td class="mono ct">{E(v)}</td><td class="mono">{", ".join(p for p,_,_ in ps)}</td><td>{reach1(ps)}</td><td class="num right nw">{s}</td></tr>' for a,p,v,c,s,u,ps in runs1[:6]],'t-run')
strip1=f'''<section class="strip calm" aria-label="Open things to fix"><div class="sum"><span class="v">0</span><span class="l">to fix</span></div><div><p class="cap">{len(W1)} wait for an update from Debian</p>{five(sv1,'first-vulnerabilities.html',' wait',False)}</div><a class="atk z" href="first-vulnerabilities.html?more=att"><span class="v">0</span><span class="l">{i('aim')}Used in attacks</span></a></section>'''
lead1=''.join(f'<li>{sev(t["sev"])}<div class="w"><a class="row" href="v-{t["key"]}.html">{E(t["title"].split(" has ")[0])}</a><div class="t2"><span>{n_(t["use"][0])+" of "+n_(len(t["cves"]))+" CVEs apply" if t["use"][0] else "None applies"}</span></div></div><div class="r">{ans(t["ans"])}</div></li>' for t in W1[:5])
page('first.html','Dashboard','index.html',fix1(head('Dashboard','Saturday, 26 December 2026',REPBTN+SCANBTN)+strip1+f'''<div class="dash"><section class="card lead"><div class="lh"><div><h2>{n_(AP1)} CVEs apply here</h2><p>of {n_(CV1)} that wait, {n_(UN1)} not checked</p></div><a class="more" href="first-vulnerabilities.html">All {len(W1)}{i('next')}</a></div><ol>{lead1}</ol></section>
<div class="col top">{plain('log-01','<dl class="kv">'+''.join(f'<dt>{a}</dt><dd>{b_}</dd>' for a,b_ in facts1)+'</dl>','<a class="more" href="first-machine.html">Open</a>')}
{plain('Last scan','<p class="say">Today 05:00, <b>0</b> new, <b>1</b> fixed</p><p class="say">Next one tomorrow, 05:00</p>','<a class="more" href="first-scans.html">Open</a>')}</div>
{plain('Runs now',rt,f'<a class="more" href="first-machine-services.html">All {len(runs1)}</a>',cls='full')}</div>'''),live=False,nav_=NAV1)
N1=f'<b>0</b> to fix, <b>{len(W1)}</b> wait for the maker'
page('first-vulnerabilities.html','Vulnerabilities','vulnerabilities.html',fix1(head('Vulnerabilities',N1,REPBTN)+waitlist('first-vulnerabilities.html')),live=False,nav_=NAV1)
M1=dict(at['log-01']); M1.update(s=[0]*5,wait=len(W1),things=W1)
page('first-machines.html','Machines','machines.html',fix1(head('Machines','One machine, scanned today',ADDBTN+btn('New scan','scans','scan-new.html',main=True))+f'<section class="card">{table(["x","ip","sys","sc2","w120","last2","own"],["Machine","Address","System","Severity","Waiting","Last scan","Owner"],[re.sub(r"<td class=.pick.>.*?</td>","",mrow(M1)).replace("<td class="+chr(34)+"right2"+chr(34)+">","<td>52</td><td class="+chr(34)+"right2"+chr(34)+">")],"mt")}</section>'),live=False,nav_=NAV1)
L1={'':'first-machine.html','software':'first-machine-software.html','services':'first-machine-services.html','history':'first-machine-history.html'}
def mpage1(tab,body,scripts=()):
    global page; p0=page
    def page_(f,t,h_,b_,s_=(),**k): p0(f,t,h_,fix1(b_).replace('m-log-01-edit.html','m-log-01-edit.html'),s_,live=False,nav_=NAV1)
    page=page_
    try: mpage(M1,'log-01',tab,body,{'':len(W1),'software':SW['log-01'],'services':len(ports('log-01'))+len(noport('log-01'))},scripts,file=L1[tab],links=L1)
    finally: page=p0
mpage1('',waitlist('first-machine.html','log-01'))
mpage1('software',software(M1)[1].replace('m-log-01-software.html','first-machine-software.html').replace('6.12.90-2','6.12.122-1').replace('linux-image-6.12.90+deb13','linux-image-6.12.122+deb13'))
mpage1('services',services(M1)[1])
mpage1('history',f'<section class="hist"><div class="day"><h3>Today</h3><ul><li><time>05:06</time>{i("scans")}<span><b>Scanned</b> <span class="v2">1 fixed</span></span><span class="v2">Nightly scan</span></li><li><time>05:06</time>{i("check")}<span><b>Fixed: Linux kernel is out of date</b></span><span class="v2"></span></li><li><time>04:12</time>{i("restart")}<span><b>Restarted</b> <span class="v2">6.12.122 runs</span></span><span class="v2"></span></li></ul></div><div class="day"><h3>Friday, 4 December</h3><ul><li><time>14:22</time>{i("scans")}<span><b>First scan</b> <span class="v2">363 packages, 51 found</span></span><span class="v2"></span></li><li><time>14:10</time>{i("plus")}<span><b>Added by J. Hale</b></span><span class="v2"></span></li></ul></div></section>')
def vuln1(t,f):
    global page; p0=page
    def page_(a,b_,c_,d_b,s_=(),**k): p0(a,b_,c_,fix1(d_b).replace('href="vulnerabilities.html"','href="first-vulnerabilities.html"').replace('v-kernel-rest.html',f),s_,live=False,nav_=NAV1)
    page=page_; keep=A.C['linux-kernel']; A.C['linux-kernel']=[A.Y('Debian has no fix yet','`6.12.122`')]+keep[1:]
    k=t['key']; t['key']={'linux-kernel':'kernel-rest'}.get(k,k); A.C['kernel-rest']=A.C['linux-kernel']
    try: vuln(t,f)
    finally: page=p0; t['key']=k; A.C['linux-kernel']=keep
for t in W1:
    if t['key'] in MAP1: vuln1(t,MAP1[t['key']])
page('first-scans.html','Scans','scans.html',head('Scans','',SCANBTN)+f'<section class="card">{table(["x","w210","w120","w90","w90","w90"],["Scan","Start","State","~New","~Fixed","~Time"],["""<tr><td class="wide"><a class="row" href="scan-plan.html">Nightly scan</a></td><td>Tomorrow, 05:00</td><td><span class="pill">Planned</span></td><td></td><td></td><td></td></tr>""","""<tr><td class="wide"><a class="row" href="log.html">Nightly scan</a></td><td>Today, 05:00</td><td><span class="pill on">Done</span></td><td class="num">0</td><td class="num">1</td><td class="num hp">15 s</td></tr>""","""<tr><td class="wide"><a class="row" href="log.html">First scan</a></td><td>4 December, 14:22</td><td><span class="pill on">Done</span></td><td class="num">51</td><td class="num">0</td><td class="num hp">15 s</td></tr>"""])}</section>',live=False,nav_=NAV1)
# ---------- no machine yet
NAV0={'index.html':'none.html','machines.html':'none-machines.html','vulnerabilities.html':'none-vulnerabilities.html','scans.html':'none-scans.html','reports.html':'none-reports.html'}
start=lambda ic,h_,p_,acts:f'<section class="card start"><span class="tile">{i(ic)}</span><h2>{h_}</h2>{f"<p>{p_}</p>" if p_ else ""}<div class="acts">{acts}</div></section>'
ADDM=btn('Add a machine','plus','add.html',main=True)
page('none.html','Dashboard','index.html',head('Dashboard','Saturday, 26 December 2026')+start('machines','Add your first machine','Linux, Windows, a network device or a VMware host. It takes about five minutes.',ADDM+btn('Look in the network','net','settings-discovery.html')),live=False,nav_=NAV0)
for f,t,ic in [('machines','Machines','machines'),('vulnerabilities','Vulnerabilities','vuln'),('scans','Scans','scans'),('reports','Reports','reports')]:
    page(f'none-{f}.html',t,f+'.html',head(t)+start(ic,'No machine yet','',ADDM),live=False,nav_=NAV0)
# ---------- the first scan runs
NAVS={**NAV0,'index.html':'firstscan.html','vulnerabilities.html':'firstscan-vulnerabilities.html','machines.html':'firstscan-machines.html'}
steps_=[('Logs in','0.4 s','d'),('Reads software','363 packages','d'),('Reads settings','','n'),('Compares','','')]
prog=f'''<section class="card run"><div class="top"><div><h2>The first scan runs</h2><p class="q">log-01, started today, 14:22</p></div><div class="pc"><span>54</span><small>%</small></div></div><progress value="54" max="100" aria-label="Progress"></progress><ol class="stages">{''.join(f'<li class="{c}">{i({"d":"check","n":"scans"}.get(c,"clock"))}<b>{a}</b><span class="q">{b_}</span></li>' for a,b_,c in steps_)}</ol></section>'''
page('firstscan.html','Dashboard','index.html',head('Dashboard','Saturday, 26 December 2026')+prog,live=False,nav_=NAVS)
page('firstscan-vulnerabilities.html','Vulnerabilities','vulnerabilities.html',head('Vulnerabilities')+prog,live=False,nav_=NAVS)
page('firstscan-machines.html','Machines','machines.html',head('Machines','One machine, not scanned yet',ADDBTN)+f'<section class="card">{table(["x","ip","sys","sc2","last2","own"],["Machine","Address","System","Severity","Last scan","Owner"],[f"""<tr><td class="wide"><div class="mi">{i("server")}<b>log-01</b></div></td><td class="mono">10.20.0.57</td><td>Debian 13</td><td><span class="pill">Not scanned</span></td><td>Runs now</td><td class="hp">Platform</td></tr>"""],"mt")}</section>',live=False,nav_=NAVS)
