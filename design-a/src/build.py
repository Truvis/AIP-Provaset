"""Writes the pages of the sample console into ../site. Everything on a page comes from data.py and applies.py, so the numbers agree."""
from kit import *
import kit
write_icons(); os.makedirs(OUT+'/data',exist_ok=True)
for f in os.listdir(OUT+'/data'): os.remove(f'{OUT}/data/{f}')
assert TOTALN==len(D.TODO)==42 and WAITN==50
MF=lambda m,t='':f'm-{m}{"-"+t if t else ""}.html'
# ---------- the list of things to fix
VF=[('ans','Applies',[('0','Yes'),('3','Not checked'),('1','Protected'),('2','Not in use')]),('kind','What to do',[('update','Install an update'),('setting','Change a setting')]),('who','Assigned to',[('JH','Me'),('0','Nobody')]+[(k,v) for k,v in D.PEOPLE.items() if k!='JH']),('st','Status',[('Open','Open'),('In progress','In progress'),('Accepted','Accepted'),('False alarm','False alarm'),('Fixed','Fixed')]),('more','More',[('att','Used in attacks'),('late','Late')])]
def cves_of(t): 
    c=len(t['cves']); u=t['use']
    if not c: return ''
    a=u[0]+u[3] if t['ans']==3 else u[0]
    return (f'<b>{n_(u[0])}</b> <span class="q">of {n_(c)}</span>' if 0<u[0]<c else n_(c))+f'<span class="phone-w"> CVE{"" if c==1 else "s"}</span>'
AINFO='Read on the machine: does it run, and do its settings let an attacker in?'
def vrow(t,m=None,wait=False):
    onm=', '.join(t['on']); a=A.on(t,m) if m else t['ans']; a=a if t['live'] or t['st']=='Accepted' else None
    more=('att ' if t['att'] else '')+('late' if t['late'] else '')
    nm=re.sub(r' has (a known flaw|\d+ known flaws)$','',t['title']) if wait else t['title'] # the number stands in its own column
    return f'''<tr data-key="{t['key']}" data-sev="{t['sev']}" data-ans="{'' if a is None else a}" data-kind="{t['kind']}" data-who="{t['who'] or 0}" data-more="{more.strip()}" data-st="{t['st']}" data-find="{E(' '.join([t['title'],t['fix'],onm,t.get('pkg','')]))}"{'' if t['live'] else ' hidden'}><td class="first">{sev(t['sev'])}</td><td class="wide"><div class="t1"><a class="row" href="v-{t['key']}.html{'#on-'+m if m and len(t['on'])>1 else ''}">{E(nm)}</a>{ATT() if t['att'] and t['live'] else ''}{f"<span class=pill>{t['st']}</span>" if not t['live'] else ''}</div>{'' if wait else f"""<div class="t2">{i('check' if t['st']=='Fixed' else KI[t['kind']])}<span>{E('Fixed on '+D.fmt(t['closed']).replace('Today','26 Dec') if t['st']=='Fixed' else t['fix'])}</span></div>"""}</td>{'' if m or wait=='one' else f'<td>{E(onm)}</td>'}<td class="num">{cves_of(t)}</td><td>{ans(a)}</td>'''+('' if wait else f'''<td class="hp">{person(t['who'])}</td><td class="num nw right first">{due(t)}</td>''')+(f'<td class="num nw right">{D.fmt(t["fd"])}</td>' if wait else '')+'</tr>'
def fold(wait,m=None,open_=False,maker='Debian'):
    if not wait: return ''
    n=len(wait); ap=sum(1 for t in wait if t['ans']==0); one=m or wait[0]['on']==wait[-1]['on'] and open_
    cols=['sev','x']+([] if one else ['mach'])+['cves','ans','since']; h=['Severity','Package']+([] if one else ['Machine'])+['~CVEs','Applies','~Since']
    body=table(cols,h,[vrow(t,m,'one' if one else True) for t in wait],'t-wait')
    if open_: return body
    return f'<details class="fold" data-wait><summary>{i("fold")}<span><b>{n}</b> {"package waits" if n==1 else "packages wait"} for an update from {maker}</span><span class="q">{ap} appl{"ies" if ap==1 else "y"} here</span></summary>{body}</details>'
def vtable(ts,href,m=None,size=25,flt=0):
    todo=[t for t in ts if t['todo']]; wait=[t for t in ts if t['wait']]; done=[t for t in ts if not t['live']]
    cols=['sev','x']+([] if m else ['mach'])+['cves','ans','who','due']; h=['Severity','What to fix']+([] if m else ['Machine'])+['~CVEs',f'Applies{info(AINFO)}','Assigned to','~Due']
    rows=[vrow(t,m) for t in todo]; rows=[r.replace('<tr ','<tr hidden ',1) if k>=size else r for k,r in enumerate(rows)]
    return f'''<section class="card" data-list="rows" data-size="{size}">{tool(href,chips(D.sevs(ts),href),filt(VF,flt))}{table(cols,h,rows+[vrow(t,m) for t in done],'t-v')}{EMPTY}{foot(size,len(todo),href+'?page=2')}{fold(wait,m)}</section>'''
NUMS=f'<b data-count="todo">{TOTALN}</b> to fix, <b>{WAITN}</b> wait for the maker, <a href="vulnerabilities.html?st=Accepted" class="qa"><b data-count="acc">{ACCN}</b> accepted</a>'
SCANBTN=btn('New scan','plus','scan-new.html',main=True,x='data-open="new-scan"')
REPBTN=btn('Make a report','reports','reports.html')
TODAYN=D.newon(D.TODAY); TODAYF=D.fixon(D.TODAY)
WORST=sorted([m for m in D.MACH if m['at']],key=lambda m:(tuple(-x for x in m['s'][:1]),-sum(1 for t in m['things'] if t['att'] and t['todo']),tuple(-x for x in m['s'])))

# ---------- 1 dashboard
def lead(t,k=0):
    d=f'<b class="late">{t["late"]} days late</b>' if t['late'] else f'<b>{"Due today" if t["due"]=="Today" else "Due "+t["due"]}</b>'
    return f'''<li data-key="{t['key']}"{" hidden" if k>4 else ""}>{sev(t['sev'])}<div class="w"><a class="row" href="v-{t['key']}.html">{E(t['title'])}</a><div class="t2"><span>{E(t['fix'])} on {E(', '.join(t['on']))}</span>{ATT() if t['att'] else ''}</div></div><div class="r">{d}<span>{D.PEOPLE.get(t['who'],'Nobody')}</span></div></li>'''
total=lambda x:sum(D.TREND[k][x] for k in range(5))
closed=sum(sum(r[5] for r in t['cves'] if r[4]==0) for t in D.FIRST)
def five(T,href,cls='',cnt=True): return f'<div class="five{cls}">'+''.join(f'<a class="s{k}{"" if T[k] else " z"}" href="{href}?sev={k}"><span class="v"{f" data-count=s{k}" if cnt else ""}>{T[k]}</span><span class="bar"></span><span class="l">{SEV[k]}</span></a>' for k in range(5))+'</div>'
strip=f'''<section class="strip" aria-label="Open things to fix"><div class="sum"><span class="v" data-count="todo">{TOTALN}</span><span class="l">to fix<small>{WAITN} wait for the maker<br><a class="qa" href="vulnerabilities.html?st=Accepted"><span data-count="acc">{ACCN}</span> accepted</a></small></span></div>
{five(T,'vulnerabilities.html')}<a class="atk" href="vulnerabilities.html?more=att"><span class="v" data-count="att">{ATTN}</span><span class="l">{i('aim')}Used in attacks</span></a></section>'''
def sky(): # the last scan: one column for each machine, five places from Critical to Info
    return '<ol class="sky">'+''.join(f'''<li><a href="{MF(m['name'])}" aria-label="{m['name']}: {', '.join(f'{v} {SEV[k].lower()}' for k,v in enumerate(m['s']) if v) if m['at'] else 'not scanned'}"{"" if m['at'] else ' class="x"'}>{''.join(f'<i class="s{k}{"" if v and m["at"] else " z"}"></i>' for k,v in enumerate(m['s']))}<span>{m['name']}</span></a></li>''' for m in WORST+[at['backup-01']])+'</ol>'
risk=table(['x','sys','own','sc','att'],['Machine','System','Owner','Severity','~Used in attacks'],[f'<tr><td class="wide"><div class="mi">{i(m["icon"])}<a class="row" href="{MF(m["name"])}">{m["name"]}</a></div></td><td>{m["system"]}</td><td class="hp">{m["team"]}</td><td>{scale(m["s"])}</td><td class="num hp">{sum(1 for t in m["things"] if t["att"] and t["todo"])}</td></tr>' for m in WORST[:5]],'t-risk')
body=head('Dashboard','Saturday, 26 December 2026',REPBTN+SCANBTN)+strip+f'''<div class="dash">
<section class="card lead"><div class="lh"><div><h2>Fix these first</h2><p>Five updates close {n_(closed)} CVEs that apply here</p></div><a class="more" href="vulnerabilities.html">All {TOTALN}{i('next')}</a></div><ol>{''.join(lead(t,k) for k,t in enumerate(D.TODO[:9]))}</ol></section>
<div class="col">{plain('Trend, 12 weeks',f'<p class="say"><b>{TOTALN}</b> open, {total(0)-total(-1)} fewer than on 3 October</p>{trend(WK,D.TREND,252,"Open things to fix by severity, each week from 3 October to 26 December")}')}
{plain('Last scan',f'<p class="say">Today 05:00, <b>11</b> of 12 machines, <b>{len(TODAYN)}</b> new, <b>{len(TODAYF)}</b> fixed</p>{sky()}<div class="miss"><span class="pill">Not scanned</span><a href="{MF("backup-01")}"><b>backup-01</b></a><span class="q">Login refused</span><a class="last" href="settings-logins.html" aria-label="Fix the login of backup-01">Fix</a></div>','<a class="more" href="scan-last.html">Open</a>')}</div>
{plain('Machines most at risk',risk,'<a class="more" href="machines.html">All 12</a>',cls='full')}</div>'''
page('index.html','Dashboard','index.html',body)

# ---------- 2 the list
IDX=['data/cves.js']
page('vulnerabilities.html','Vulnerabilities','vulnerabilities.html',head('Vulnerabilities',NUMS,REPBTN)+vtable(D.ALL,'vulnerabilities.html'),IDX)
open(f'{OUT}/data/cves.js','w').write('/* Sample: the CVE numbers inside of each row, with a letter for the answer: yes (a), protected (b), not in use (c), not checked (d). */\nwindow.PV_CVES='+json.dumps({t['key']:' '.join(r[0][4:]+'abcd'[r[4]] for r in t['cves']) for t in D.ALL if t['cves'] and t['live']},separators=(',',':'))+';\n')

# ---------- 3 one vulnerability
_dt=lambda s:(lambda a:f"{int(a[2])} {['January','February','March','April','May','June','July','August','September','October','November','December'][int(a[1])-1]} {a[0]}")(s.split('-'))
KEV={'CVE-2026-52910':'2026-12-09','CVE-2026-53266':'2026-09-18','CVE-2026-53362':'2026-08-27'}
RANSOM={'esxi','fortios-ssl-vpn'}
REPORTS={'fortios-ssl-vpn':[('Fortinet','Analysis of Threat Actor Activity','10 April 2025','https://www.fortinet.com/blog/psirt-blogs/analysis-of-threat-actor-activity')],
 'esxi':[('Microsoft','Ransomware operators exploit ESXi hypervisor vulnerability for mass encryption','29 July 2024','https://www.microsoft.com/en-us/security/blog/2024/07/29/ransomware-operators-exploit-esxi-hypervisor-vulnerability-for-mass-encryption/')],
 'tomcat':[('Apache Tomcat','CVE-2025-24813, message to the users','10 March 2025','https://lists.apache.org/thread/j5fkjv2k477os90nczf2v9l61fb0kkgq')],
 'sudo-chroot':[('Sudo project','Local Privilege Escalation via chroot option','30 June 2025','https://www.sudo.ws/security/advisories/chroot_bug/')],
 '7zip':[('Trend Micro','Ukrainian Organizations Targeted in Zero-Day Campaign and Homoglyph Attacks','4 February 2025','https://www.trendmicro.com/en_us/research/25/a/cve-2025-0411-ukrainian-organizations-targeted.html')],
 'notepad':[('Notepad++','Notepad++ Hijacked by State-Sponsored Hackers','2 February 2026','https://notepad-plus-plus.org/news/hijacked-incident-info-update/')]}
REACH={'inet':('globe','Everybody in the internet'),'net':('net','The whole network'),'all':('net','All addresses of this machine'),'self':('lock','Only this machine')}
toof=lambda t:'December 2026' if t['fix'].startswith('Install the Dec') else re.sub(r'^(Update to |Move to )','',t['fix'])
fixedn=lambda t:sum(r[5] for r in t['cves'])
def nl(t,c): return f'{c} {"needs" if c==1 else "need"}'
def result(ic,b,s='',cls='',x=''): return f'<div class="result {cls}" role="status">{i(ic)}<div><b>{b}</b>{f"<span>{s}</span>" if s else ""}{x}</div></div>'
def fixbox(t,state='',file=''):
    c=len(t['cves']); fixed=fixedn(t); on=names(t['on']); w='<h2>Fix</h2>'; res=''; steps=[]
    gone=t['st']=='Fixed' or state=='gone'
    if t['kind']=='update':
        to=toof(t); long=' long' if len(to)+len(t['have'])>20 else ''
        w+=f'<div class="vers{long}"><span class="old">{E(t["have"])}</span>{i("right")}<span>{E(to)}</span></div>'
        if c and not gone:
            fa=sum(1 for r in t['cves'] if r[5] and r[4]==0); a=t['use'][0]
            w+=bars([('r-on',fixed),('r-off',c-fixed)],'line',f'{n_(fixed)} of {n_(c)} CVEs closed',10)+f'<p class="closes"><b>Closes {n_(fixed) if fixed<c else "all "+n_(c) if c>1 else "the"} CVE{"" if c==1 else "s"}</b>{f", {n_(fa)} of the {n_(a)} that apply" if a and fa<a else ""}</p>'
    elif t['kind']=='setting': w+=f'<div class="vers long">{E(t["fix"])}</div>'
    else: w+=f'<div class="vers long">No update from Debian yet</div><p class="note">{i("clock")}Looked today, 04:30. You get a message when it is there.</p>'
    if gone:
        d='today, 14:06' if state=='gone' else 'on '+D.fmt(t['closed']).replace('Today','26 Dec')
        read='log-01 runs 6.12.122' if state=='gone' else t['why']
        return f'<div class="fix gone"><div class="what">{w}</div><div class="how">{result("check","Fixed "+d,E(read),"ok")}</div></div>'
    if t['kind']=='none': return f'<div class="fix slim"><div class="what">{w}</div></div>'
    if t['steps'] and not t['cmd']: steps+=[f'<b>{E(s)}</b>' for s in t['steps']]
    elif t['cmd']: steps.append(f'<b>{"Run this on" if t["kind"]=="update" else "Change it on"} {E(on)}</b>{cmd(t["cmd"])}')
    if t['link'] and steps: steps[-1]+=f'<a class="lk" href="{t["link"][1]}" target="_blank" rel="noopener">{E(t["link"][0])}{i("external")}</a>'
    if t['restart'] and t['cmd']: steps.append(f'<b>Restart {E(t["restart"])}</b>'+(cmd('sudo reboot') if state=='restart' else ''))
    if not steps: steps.append(f'<b>{E(t["fix"])} on {E(on)}</b>')
    done={'restart':1}.get(state,0)
    check=f'<form method="post" action="v-linux-kernel-checking.html">{btn("Scan again to check","again",main=True)}</form>' if t['key']=='linux-kernel' else f'<form method="get" action="scan-running.html"><input type="hidden" name="new" value="{",".join(t["on"])}">{btn("Scan again to check","again",main=True)}</form>'
    if state=='checking': check=f'<button class="btn main" type="button" disabled>{i("again")}Scan again to check</button>'; res=f'<div class="result" role="status" data-then="v-linux-kernel-still.html">{i("scans")}<div><b>Scanning log-01</b><span>Reads software, about 2 minutes left</span><progress value="38" max="100" aria-label="Progress of the scan"></progress></div></div>'
    if state=='still': res=result('alert','Still 6.12.90: the update is not installed yet','Scanned today, 14:06')
    if state=='restart': res=result('restart','6.12.122 is installed, 6.12.90 still runs','Scanned today, 14:06')
    li=''.join(f'<li{" class=done" if k<done else " class=now" if done and k==done else ""}>{s}</li>' for k,s in enumerate(steps+[check]))
    return f'<div class="fix{" slim" if False else ""}">{res}<div class="what">{w}{"" if t["restart"] or t["kind"]!="update" else f"""<p class="note">{i("restart")}No restart of the machine</p>"""}</div><div class="how"><ol class="todo">{li}</ol></div></div>'
SAY={'y':'Met: ','p':'Not met: ','u':'Not met: ','q':'Not read: '}
def condtable(t,m,here=True):
    cs=A.conds(t,m); extra=''
    for s,a,b,n in cs:
        if s=='p' and n: extra+=f'<p class="keep">{i("lock")}<span>{code(n)}</span></p>'
        if s=='q' and n: extra+=f'<div class="let"><b>Let the scanner read it</b>{cmd(n)}<form method="get" action="scan-running.html"><input type="hidden" name="new" value="{m}">{btn("Scan again","again",small=True)}</form></div>'
    if t['key']=='linux-kernel': extra+=f'<p class="keep">{i("lock")}<span>{code("Keep `kernel.unprivileged_bpf_disabled 2`: it protects against %d CVEs."%t["use"][1])}</span></p>'
    return f'<table class="conds"><thead><tr><th>What it takes</th><th>Read on {m}</th></tr></thead><tbody>{"".join(f"<tr class={s}><td>{i(chr(99)+chr(45)+s)}<span class=sr>{SAY[s]}</span><span>{code(a)}</span></td><td>{code(b)}</td></tr>" for s,a,b,_ in cs)}</tbody></table>{extra}'
def split(t,href):
    c=len(t['cves']); parts=[(k,t['use'][k]) for k in(0,3,1,2) if t['use'][k]] if c else []
    if len(parts)<2 or c<5: return ''
    return f'<div class="split">'+bars([(f'a{k}',v) for k,v in parts],'usebar',', '.join(f'{A.WORD[k]} {n_(v)}' for k,v in parts),26,.6)+'<div class="uses">'+''.join(f'<a href="{href}?ans={k}#cves" data-pick-ans="{k}">{ans(k)}<b>{n_(v)}</b></a>' for k,v in parts)+'</div></div>'
def applies(t,file,state=''):
    if t['st']=='Fixed': return ''
    ms=t['on']; sp=split(t,file); c=len(t['cves']); u=t['use']; k=u[t['ans']] if u else 0
    cnt=f'<b>{n_(k)} of {pl(c,"CVE")}</b> ' if u and 0<k<c else ''; read=f'<span class="q read">Read today, {"14:06" if state in("still","restart") else at[ms[0]]["at"]}<a href="log.html">Log</a></span>'
    if len(ms)==1:
        m=ms[0]; top=f'<p class="averd">{ans(A.on(t,m),True)}<span>{cnt}on <a href="{MF(m)}">{m}</a>, {at[m]["system"]}</span></p>'; body=condtable(t,m)
    else:
        a=[A.on(t,m) for m in ms]; k=a.count(t['ans']); top=f'<p class="averd">{ans(t["ans"],True)}<span>{cnt}on {f"{k} of {len(ms)}" if k<len(ms) else "both" if len(ms)==2 else "all "+str(len(ms))} machines</span></p>'
        order=sorted(ms,key=lambda m:[0,3,1,2].index(A.on(t,m)))
        body='<ul class="hosts">'+''.join(f'<li><details{" open" if x==0 or A.on(t,m)!=A.on(t,order[0]) else ""}><summary>{i("fold")}<b>{m}</b><span class="q">{at[m]["system"]}, {at[m]["team"]}</span>{ans(A.on(t,m))}</summary><div id="on-{m}">{condtable(t,m)}</div></details></li>' for x,m in enumerate(order))+'</ul>'
    return f'<div class="applies" id="applies"><div class="ah"><h2>Does it apply here?</h2>{read}</div><div class="agrid{" one" if not sp else ""}"><div>{top}{body}</div>{sp}</div></div>'
def side(t,state=''):
    opts=lambda l,s:''.join(f'<option{" selected" if x==s else ""}>{x}</option>' for x in l)
    rep=REPORTS.get(t['key'],[]) if t['live'] else []
    ev=[(t['ft'],f'Found by the {"first" if t["ft"]==max(D.FIRSTSCAN[x] for x in t["on"]) and t["ft"].hour!=5 else "nightly"} scan')]
    if t['avail'] and t['key']=='linux-kernel': ev.append((D.t_(t['avail'],'09:00'),'Debian published 6.12.122'))
    if t['key']=='windows-server-2022': ev.append((D.t_(t['avail'],'19:00'),'First used in attacks'))
    if t['taken']:
        p,x=t['taken']; ev.append((x,f'{D.PEOPLE[p]} took it' if p==t['who'] else f'{D.PEOPLE[p]} assigned it to {D.PEOPLE[t["who"]]}'))
    if t['st']=='Accepted': a=D.ACCEPT[t['key']]; ev.append((a[1],f'{D.PEOPLE[a[0]]} accepted the risk until {_dt(a[2].isoformat())}',a[3]))
    if t['closed']: ev.append((D.t_(t['closed'],at[t['on'][0]]['at']),'Fixed, checked by the nightly scan'))
    if t['key']=='openssh-signal-handler': ev.append((D.t_(D.d_(12,24),'16:20'),'L. Costa','LoginGraceTime 0 is on app-02 until the hold on the package is gone.'))
    if state in('still','restart','gone','checking'): ev.append((D.t_(D.TODAY,'14:05'),'J. Hale scanned log-01'))
    if state=='gone': ev.append((D.t_(D.TODAY,'14:06'),'Fixed, checked by this scan'))
    ev.sort(key=lambda e:e[0],reverse=True)
    acts=''.join(f'<li>{E(e[1])}{f"<q>{E(e[2])}</q>" if len(e)>2 else ""}<time>{when(e[0]) if e[0].hour not in(9,19) or e[0].minute else when(e[0],True)}</time></li>' for e in ev)
    askf=f'''<form class="ask" method="post" action="#"{"" if state=="accept" else " hidden"} novalidate><b data-ask-t>Accept the risk</b>{fld("ar","Reason",'<textarea id="ar" name="reason" rows="2" required></textarea>')}<div data-until>{fld("au","Until",inp("au","2027-03-31","date",x='min="2026-12-27"'))}</div><p class="err" role="alert" hidden></p><div class="two-b">{btn("Save",main=True,small=True)}<a class="btn small" href="v-{t['key']}.html" data-no>Cancel</a></div></form>'''
    asked=f'''<form class="ask" method="post" action="#"><b>L. Costa asks to accept the risk</b><p>Until 31 January 2027</p><q>The restart of log-01 is planned for the end of January.</q><div class="two-b">{btn("Accept",main=True,small=True)}{btn("Refuse",small=True)}</div></form>''' if state=='asked' else ''
    st=['Open','In progress','Accept the risk','False alarm']+(['Fixed'] if t['st']=='Fixed' or state=='gone' else []); now='Fixed' if state=='gone' else 'Accept the risk' if state=='accept' else t['st'].replace('Accepted','Accept the risk')
    first=f'''<section class="ctl">{asked}<form method="post" action="#" data-auto><div class="fld"><label for="st">Status</label><select id="st" name="status">{opts(st,now)}</select></div><div class="fld"><label for="wh">Assigned to</label><select id="wh" name="person" data-say="Saved">{opts(['Nobody']+list(D.PEOPLE.values()),D.PEOPLE.get(t['who'],'Nobody'))}</select></div><div class="fld"><label for="du">Due{f" <b class=late>{t['late']} days late</b>" if t['late'] else ""}</label><input id="du" name="due" type="date" value="{t['dd'] or ''}" data-say="Saved"></div><button class="btn nojs" type="submit">Save</button></form>{askf}</section>'''
    rp='<section><h2>Threat reports</h2><ul class="links">'+''.join(f'<li><a href="{u}" target="_blank" rel="noopener">{E(x)}{i("external")}</a><span>{p}, {d}</span></li>' for p,x,d,u in rep)+'</ul></section>' if rep else ''
    return f'''<aside class="aside" data-key="{t['key']}" data-sev="{t['sev']}" data-att="{1 if t['att'] else 0}" data-st="{t['st']}" data-todo="{1 if t['kind']!='none' else ''}">{first}{rp}<section><h2>Activity</h2><ul class="acts-l">{acts}</ul><form method="post" action="#" class="cmt" data-comment><label class="sr" for="cm">Comment</label><textarea id="cm" name="text" rows="2" placeholder="Write a comment"></textarea>{btn("Send",small=True)}</form></section></aside>'''
def cverow(r,to): 
    n=r[0]; return f'<tr><td class="cve first mono"><a href="https://www.cve.org/CVERecord?id={n}" target="_blank" rel="noopener">{n}</a></td><td class="ct wide"><span>{E(r[1])}</span>{f"<div class=under-t>{ATT()}</div>" if r[6] else ""}</td><td>{sev(r[2]," gone" if r[4]==2 else "")}</td><td class="an">{ans(r[4],why=r[8])}</td>'+(f'<td class="right">{f"<span class=mono>{E(to)}</span>" if r[5] else "<span class=none>No update yet</span>"}</td>' if to else '')+'</tr>'
def vuln(t,file='',state=''):
    file=file or f"v-{t['key']}.html"; k=t['key']=='linux-kernel'; c=len(t['cves']); on=' and '.join(t['on'])
    desc='' if state=='gone' else t['desc']
    kd=sorted(x for x in (KEV.get(r[0]) or r[7] for r in t['cves'] if r[6] and r[4]==0) if x); atts=[r[0] for r in t['cves'] if r[6] and r[4]==0]
    full=ATT(True,f"Used in attacks since {_dt(kd[0])}{', by ransomware groups' if t['key'] in RANSOM else ''}") if atts and t['live'] else ''
    cisa=f' <a class="cisa" href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve={atts[0]}" target="_blank" rel="noopener">CISA list{i("external")}</a>' if full else ''
    cv='';scripts=[]
    if c and t['live'] and state!='gone':
        from collections import Counter; to=toof(t) if t['kind']=='update' else ''; mixed=0<t['use'][0]<c; rows=t['cves']; first=[r for r in rows if r[4]==0] if mixed else rows; big=c>4
        cn=Counter(r[2] for r in first); cnt=[cn.get(x,0) for x in range(4)]
        us=[(str(x),A.WORD[x]) for x in(0,3,1,2) if t['use'][x]]; fx=[('fix','Update',[('1','Closed by the update'),('0','No update yet')])] if 0<fixedn(t)<c else []
        gs=([('ans','Applies',us)] if len(us)>1 else [])+fx+([('more','More',[('att','Used in attacks')])] if atts else [])
        cols=['cve','x','sev2','an']+(['to'] if to else []); h=['CVE','What','Severity','Applies']+(['Fixed in'] if to else [])
        cv=f'''<section class="card" id="cves"{f' data-list="cves" data-size="10" data-start="{"0" if mixed else ""}" data-fix="{E(to)}"' if big else ''}><div class="ch"><h2>CVEs <span class="n">{f"{n_(len(first))} of " if mixed and big else ""}{n_(c)}</span></h2></div>{tool(file,chips(cnt,file),filt(gs,1 if mixed else 0) if gs else '',ph='Find in this list') if big else ''}{table(cols,h,[cverow(r,to) for r in (first[:10] if big else rows)],'cvt')}{EMPTY}{foot(10,len(first),file+'?page=2') if big else ''}</section>'''
        if big:
            open(f'{OUT}/data/c-{t["key"]}.js','w').write('/* Sample: public CVE numbers and titles. [number, title, severity, score, answer, closed, used in attacks, why] */\nwindow.CVES='+json.dumps([[r[0][4:],r[1],r[2],r[3],r[4],r[5],1 if r[6] else 0,r[8]] for r in rows],separators=(',',':'),ensure_ascii=False)+';\n'); scripts=[f'data/c-{t["key"]}.js']
            cv+=f'<template id="att-t">{ATT()}</template>'
    pill='Fixed' if state=='gone' else t['st'] if not t['live'] else ''
    rest=plain('Still open',f'<div class="miss"><span>777 CVEs of this kernel wait for the next update from Debian</span></div>') if state=='gone' else ''
    if t['st']=='Fixed': rest=plain('Machines',table(['x','sys','own','last'],['Machine','System','Owner','~Last scan'],[f'<tr><td class="wide"><div class="mi">{i(at[m]["icon"])}<a class="row" href="{MF(m)}">{m}</a></div></td><td>{at[m]["system"]}</td><td class="hp">{at[m]["team"]}</td><td class="right num nw">Today, {at[m]["at"]}</td></tr>' for m in t['on']]),n=len(t['on']))
    body=f'''{back('vulnerabilities.html','Vulnerabilities')}<header class="vh"><div class="tags">{sev(t['sev'])}{info(t['sevwhy']) if t['sevwhy'] and t['live'] else ''}{full if state!='gone' else ''}{cisa if state!='gone' else ''}<span data-pill>{f"<span class=pill>{pill}</span>" if pill else ''}</span></div><h1>{E(t['title'])}</h1>{f"<p>{E(desc)}</p>" if desc else ""}</header><div class="two"><div class="grid"><section class="card act">{fixbox(t,state)}{applies(t,file,state) if state!='gone' else ''}</section>{rest}{cv}</div>{side(t,state)}</div>'''
    page(file,t['title'],'vulnerabilities.html',body,scripts)
for t in D.ALL: vuln(t)
K=by['linux-kernel']
for s in ('checking','still','restart','gone','accept','asked'): vuln(K,f'v-linux-kernel-{s}.html',s)
exec(open(os.path.join(D.HERE,'build_machines.py')).read())
for f in ('build2.py','settings.py','search.py','first.py','add.py','gate.py','parts.py'):
    p=os.path.join(D.HERE,f)
    if os.path.exists(p): exec(open(p).read())
for f in os.listdir(OUT):
    if f.endswith('.html') and f not in FILES: os.remove(f'{OUT}/{f}')
    if f in('app.css','report.js') : pass
assert len(set(FILES))==len(FILES),[f for f in FILES if FILES.count(f)>1]
print(len(FILES),'pages')
