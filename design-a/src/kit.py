"""The frame of a page and the parts that every page shares. No inline style and no inline script: the pages are served with the policy of the product."""
import json,re,html,os,sys
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
import data as D, applies as A
from data import when,by
OUT=os.path.join(os.path.dirname(D.HERE),'site')
E=lambda s:html.escape(str(s),quote=True)
SEV=D.SEV; n_=lambda n:f'{n:,}'; pl=lambda n,a,b=None:f'{n_(n)} {a if n==1 else b or a+"s"}'
names=lambda a:a[0] if len(a)==1 else ', '.join(a[:-1])+' and '+a[-1] if a else ''
code=lambda s:re.sub(r'`([^`]*)`',r'<code>\1</code>',E(s)) # `words` that a machine wrote
# ---------- icons: the set of the product and what this design adds. Each one is a file in site/icons, all.svg has them all.
SYM=dict(re.findall(r'<symbol id="i-([\w-]+)" viewBox="0 0 16 16">(.*?)</symbol>',open('/home/user/provaset-pages/design/icons/all.svg').read()))
NEW={
 'dash':'<path d="M2.2 2.2h4.900v6.300H2.200zM8.900 2.200h4.900v3.600H8.900zM8.900 7.500h4.900v6.300H8.900zM2.200 10.200h4.900v3.600H2.200z"/>',
 'vuln':'<path d="M8 1.700l5.200 1.900v4.200c0 3.200-2.200 5.300-5.200 6.500-3-1.200-5.200-3.300-5.200-6.500V3.600zM8 5.200v3.200M8 10.700v.05"/>',
 'server':SYM['machines'],'desktop':'<path d="M2 2.900h12v7.600H2zM5.400 13.300h5.200M8 10.500v2.800"/>',
 'wall':'<path d="M2 3h12v10H2zM2 6.300h12M2 9.700h12M6 3v3.300M10 6.300v3.400M6 9.700V13"/>',
 'sun':'<circle cx="8" cy="8" r="3"/><path d="M8 1.400v1.300M8 13.300v1.300M1.400 8h1.300M13.300 8h1.300M3.300 3.300l.9.9M11.800 11.800l.9.9M12.700 3.300l-.9.9M4.200 11.800l-.9.9"/>',
 'moon':'<path d="M13.300 9.600A5.700 5.700 0 0 1 6.400 2.700a5.700 5.700 0 1 0 6.900 6.900z"/>',
 'info':'<circle cx="8" cy="8" r="6"/><path d="M8 7.300v3.600M8 5v.05"/>','right':'<path d="M2.500 8h11M9.500 4l4 4-4 4"/>',
 'update':'<path d="M8 13V3.500M4 7.200l4-4 4 4"/>',
 'net':'<path d="M5.900 1.900h4.200v3.600H5.900zM1.900 10.500h4.200v3.600H1.900zM9.900 10.500h4.200v3.600H9.900zM8 5.500V8M4 10.500V8h8v2.500"/>',
 'fold':'<path d="M6 3.500L10.500 8 6 12.500"/>',
 # the four answers
 'a-yes':'<circle cx="8" cy="8" r="4.500" fill="currentColor" stroke="none"/>',
 'a-prot':'<path d="M8 1.900l5 1.800v4c0 3.100-2.100 5.100-5 6.300-2.900-1.200-5-3.200-5-6.300v-4z"/><path d="M5.800 7.900l1.600 1.600 2.900-3.200"/>',
 'a-off':'<circle cx="8" cy="8" r="4.300"/><path d="M6 8h4"/>',
 'a-unk':'<path d="M5.500 6.200c.1-1.600 1.200-2.400 2.500-2.400s2.500.8 2.500 2.200c0 1.900-2.500 2-2.500 3.700M8 12.300v.05"/>',
 # one condition: met, a setting stands in the way, nothing uses it, not read
 'c-y':'<circle cx="8" cy="8" r="6.800" fill="currentColor" stroke="none"/><path class="in" d="M5.200 8.200l1.900 1.900 3.700-4.100"/>',
 'c-p':'<path d="M8 1.400l5.600 2v4.500c0 3.400-2.300 5.600-5.600 6.900-3.300-1.300-5.600-3.500-5.600-6.900V3.400z" fill="currentColor" stroke="none"/><path class="in" d="M5.400 7.900l1.900 1.900 3.300-3.700"/>',
 'c-u':'<circle cx="8" cy="8" r="6"/><path d="M5.400 8h5.200"/>',
 'c-q':'<circle cx="8" cy="8" r="6" stroke-dasharray="2 2.300"/><path d="M6.500 6.600c.1-1 .8-1.400 1.500-1.400s1.500.5 1.500 1.300c0 1.100-1.500 1.200-1.500 2.300M8 10.900v.05"/>',
 'screen':'<path d="M1.800 2.800h12.400v8.200H1.800zM8 11v2.700M5 13.700h6"/>','pause':'<path d="M5.700 3.500v9M10.300 3.500v9"/>','edit':'<path d="M3 13l.7-3L10.800 2.900l2.300 2.300L6 12.300zM9.300 4.400l2.300 2.300"/>','trash':'<path d="M3 4.300h10M6.300 4.300V2.600h3.400v1.700M4.300 4.300l.6 9.100h6.200l.6-9.100"/>','drag':'<path d="M5 4h6M5 8h6M5 12h6"/>','send':'<path d="M2.300 8L13.700 2.700 10.300 13.500 7.500 9.300z"/>','out':'<path d="M9.500 3v-.7h-7v11.400h7V13M6 8h7.500M10.700 5.200L13.500 8l-2.800 2.800"/>',
}
SYM.update(NEW)
def write_icons():
    d=OUT+'/icons'; os.makedirs(d,exist_ok=True); css='fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"'
    for f in os.listdir(d): os.remove(d+'/'+f)
    clean=lambda b:b.replace('class="in"','stroke="#fff"')
    for k in sorted(SYM): open(f'{d}/{k}.svg','w').write(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="16" height="16" {css}>{clean(SYM[k])}</svg>\n')
    open(d+'/all.svg','w').write('<svg xmlns="http://www.w3.org/2000/svg">\n'+''.join(f'<symbol id="i-{k}" viewBox="0 0 16 16">{SYM[k]}</symbol>\n' for k in sorted(SYM))+'</svg>\n')
    open(d+'/logo.svg','w').write(LOGO.replace('<svg ','<svg xmlns="http://www.w3.org/2000/svg" ').replace('<rect ','<rect fill="#0f479f" ')+'\n')
LOGO='<svg viewBox="0 0 32 32" aria-hidden="true"><rect width="32" height="32" rx="8"/><g transform="translate(4 3.5) scale(.76)" fill="none" stroke="#fff" stroke-width="3.6"><path d="M7 27V5h10a7 7 0 0 1 0 14H12"/><circle cx="24.5" cy="25" r="2.6" fill="#fff" stroke="none"/></g></svg>'
def i(name,cls=''): assert name in SYM,name; return f'<svg class="i{" "+cls if cls else ""}" aria-hidden="true"><use href="#i-{name}"/></svg>'
NAV=[('index.html','Dashboard','dash'),('machines.html','Machines','machines'),('vulnerabilities.html','Vulnerabilities','vuln'),('scans.html','Scans','scans'),('reports.html','Reports','reports')]
FILES=[]; CSS=['00_base','10_frame','20_parts','30_dashboard','40_vulnerability','45_machine','50_scans','60_reports','70_settings','80_gate','90_small']
HEADCSS=''.join(f'<link rel="stylesheet" href="css/{c}.css">' for c in CSS); SCRIPT='<script src="%s" defer></script>'
JSICONS={'close','check','aim','prev','next','search','server','desktop','wall','layers','stop','restart','a-yes','a-prot','a-off','a-unk','machines','vuln','box','net','reports','settings','key'}
def defs(extra=()):
    s='<svg class="defs" aria-hidden="true"><defs><pattern id="hatch" width="5" height="5" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect class="h1" width="5" height="5"/><rect class="h2" width="1.1" height="5"/></pattern></defs>'+''.join(f'<symbol id="i-{k}" viewBox="0 0 16 16">{SYM[k]}</symbol>' for k in sorted(extra))+'</svg>'
    return s
def doc(file,title,body,scripts=(),cls='',icons=()):
    FILES.append(file); d=defs(set(icons)|set(re.findall(r'href="#i-([\w-]+)"',body))) # a page carries the drawings that it uses
    open(f'{OUT}/{file}','w').write(f'<!doctype html>\n<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><title>{E(title)} | Provaset</title><link rel="icon" href="icons/logo.svg">{HEADCSS}<script src="app.js"></script>{"".join(SCRIPT%x for x in ("sample.js",*scripts))}</head>\n<body{f" class={chr(34)}{cls}{chr(34)}" if cls else ""}>{d}{body}</body></html>\n')
SWITCH=lambda:f'<button class="icon-b js" type="button" data-theme-switch aria-label="Light or dark"><span class="sun">{i("sun")}</span><span class="moon">{i("moon")}</span></button>'
NAVTO={} # the first days are a small console of their own: their navigation leads to their pages
def page(file,title,here,body,scripts=(),band='',live=True,q='',nav_=None):
    to=nav_ or {}
    nav=''.join(f'<li><a href="{to.get(f,f)}"{" aria-current=page" if f==here else ""}>{i(ic)}<span class="t">{t}</span>{"<span class=live hidden></span>" if t=="Scans" and live else ""}</a></li>' for f,t,ic in NAV)
    frame=f'''<a class="skip" href="#main">Skip to the content</a>{band}
<div class="frame"><aside class="side"><a class="logo" href="index.html">{LOGO}<span>Provaset</span></a><nav aria-label="Main"><ul class="nav">{nav}</ul></nav>
<div class="low"><ul class="nav"><li><a href="settings.html"{" aria-current=page" if here=="settings.html" else ""}>{i("settings")}<span class="t">Settings</span></a></li></ul><div class="me"><a href="account.html"{" aria-current=page" if here=="account.html" else ""}><span class="av">JH</span><span>J. Hale<small>Administrator</small></span></a>{SWITCH()}</div></div></aside>
<div class="col-m"><header class="topbar"><div><a class="logo" href="index.html" aria-label="Provaset, dashboard">{LOGO}</a><form class="find" role="search" action="search.html" method="get"><label>{i("search")}<span class="sr">Search machines, vulnerabilities, CVE numbers, programs and ports</span><input type="search" name="q" value="{E(q)}" placeholder="Machine, CVE, program, port" autocomplete="off" spellcheck="false"></label></form>{SWITCH()}<a class="icon-b" href="settings.html" aria-label="Settings">{i("settings")}</a><a class="icon-b" href="account.html" aria-label="Your account">{i("user")}</a></div></header>
<main class="page" id="main" tabindex="-1">{body}</main></div></div>'''
    doc(file,title,frame,(*scripts,*([] if 'search.js' in scripts else ['search.js'])),icons=JSICONS)

# ---------- parts
def head(t,sub='',acts='',cls=''): return f'<header class="head {cls}"><div><h1>{t}</h1>{f"<p class=sub>{sub}</p>" if sub else ""}</div>{f"<div class=acts>{acts}</div>" if acts else ""}</header>'
def plain(t,body,more='',n='',cls='',id=''): return f'<section class="plain {cls}"{f" id={id}" if id else ""}><div class="ph"><h2>{t}{f" <span class=n>{n}</span>" if n!="" else ""}</h2>{more}</div>{body}</section>'
back=lambda href,t:f'<a class="back" href="{href}">{i("prev")}{t}</a>'
sev=lambda k,x='':f'<span class="sev s{k}{x}">{SEV[k]}</span>'
ATT=lambda full=False,txt='Used in attacks': f'<span class="att{" full" if full else ""}">{i("aim")}{txt}</span>'
info=lambda t:f'<button class="info" type="button" aria-label="{E(t)}">{i("info")}<span aria-hidden="true">{E(t)}</span></button>'
AI=['a-yes','a-prot','a-off','a-unk']
def ans(k,big=False,why=''): return '' if k is None else f'<span class="ans {A.CLS[k]}{" lg" if big else ""}">{i(AI[k])}{A.WORD[k]}</span>'+(f'<span class="why">{E(why)}</span>' if why else '')
def scale(s): return '<span class="scale" role="img" aria-label="'+', '.join(f'{v} {SEV[k].lower()}' for k,v in enumerate(s))+'">'+''.join(f'<span class="s{k}{"" if v else " z"}">{v}</span>' for k,v in enumerate(s))+'</span>'
def mid(s,extra=''): return '<div class="mid">'+''.join(f'<span class="s{k}{"" if v else " z"}"><span class="v">{v}</span><span class="bar"></span><span class="l">{SEV[k]}</span></span>' for k,v in enumerate(s))+extra+'</div>'
def person(w): return f'<span class="per"><span class="av">{w}</span>{D.PEOPLE[w]}</span>' if w else '<span class="none">Nobody</span>'
KI={'update':'update','setting':'settings','none':'clock'}
def due(t): return f'<span class="late">{t["late"]} days late</span>' if t['late'] else E(t['due']) if t['due'] else '<span class="none">None</span>'
def bars(parts,cls,label,h=10,gap=.5): # parts: [(class, number)]. Widths are attributes, so no style is needed
    tot=sum(v for _,v in parts) or 1; x=0; o=''; k=[p for p in parts if p[1]]; room=100-gap*(len(k)-1); m=1.4
    w=[max(m,room*v/tot) for _,v in k]; f=room/sum(w)
    for (c,_),b in zip(k,w): b*=f; o+=f'<rect class="{c}" x="{x:.2f}%" y="0" width="{b:.2f}%" height="{h}" rx="{min(4,h/2)}"/>'; x+=b+gap
    return f'<svg class="{cls}" width="100%" height="{h}" role="img" aria-label="{E(label)}">{o}</svg>'
def chips(counts,href,lead='',on=None): return f'<div class="chips">{f"<span class=lead>{lead}</span>" if lead else ""}'+''.join(f'<a class="chip" href="{href}?sev={k}" data-sev="{k}"{" aria-current=true" if on==k else ""}><i class="sq s{k}"></i>{SEV[k]} <b>{n_(v)}</b></a>' for k,v in enumerate(counts))+'</div>'
def filt(groups,on=0,open_=False):
    return f'<details class="pop"{" open" if open_ else ""}><summary class="btn">{i("filter")}Filter<span class="fcount"{"" if on else " hidden"}>{on or ""}</span></summary><div class="panel"><div class="sheet-h"><b>Filter</b><button class="icon-b js" type="button" data-shut-pop aria-label="Close">{i("close")}</button></div>'+''.join(f'<fieldset><legend>{l}</legend>'+''.join(f'<label class="ck"><input type="checkbox" name="{k}" value="{E(v)}" data-word="{E(t)}">{E(t)}</label>' for v,t in o)+'</fieldset>' for k,l,o in groups)+f'<div class="sheet-f"><button class="btn main small" type="submit">Show<span data-hits></span></button><button class="btn small" type="reset" data-clear>Clear</button></div></div></details>'
def tool(action,ch='',f='',ph=''):
    s=f'<label class="search">{i("search")}<span class="sr">{ph}</span><input type="search" name="in" placeholder="{ph}" autocomplete="off"></label>' if ph else ''
    return f'<form class="bar-t" method="get" action="{action}">{s}{ch}{f}</form><div class="onf" hidden></div>'
def foot(size=0,total=0,href='#'): 
    h='' if total>size else ' hidden'
    return f'<div class="foot"{h}><span class="count">{f"1 to {size} of {n_(total)}" if total>size else ""}</span><span class="go"><span class="btn small off" data-p>{i("prev")}Back</span><a class="btn small" data-n href="{href}">Next{i("next")}</a></span></div>'
EMPTY='<div class="empty" hidden><span>Nothing matches</span><button class="btn small js" type="button" data-clear>Clear</button></div>'
def cmd(text,label='Copy the command'): return f'<div class="cmd"><code tabindex="0">{E(text)}</code><button class="icon-b js" type="button" data-copy aria-label="{label}">{i("copy")}</button></div>'
def table(cols,heads,rows,cls='',body='',attr=''):
    """cols: names of the columns for the widths. heads: words, '~word' for the right side, '-word' for the screen reader alone."""
    th=''.join('<th%s>%s</th>'%(' class="num"' if h.startswith('~') else ' class="pick"' if c=='pick' else '',f'<span class="sr">{h[1:]}</span>' if h.startswith('-') else h.lstrip('~')) for c,h in zip(cols,heads))
    return f'<table class="st {cls}"><colgroup>{"".join(f"<col class=c-{c}>" for c in cols)}</colgroup><thead><tr>{th}</tr></thead><tbody{attr}>{"".join(rows)}{body}</tbody></table>'
def fld(id,label,field,hint='',err='',cls=''):
    d=' '.join(x for x in [id+'-e' if err else '',id+'-h' if hint else ''] if x)
    if d: field=re.sub(r'^<(input|select|textarea)',lambda m:m[0]+f' aria-describedby="{d}"'+(' aria-invalid="true"' if err else ''),field)
    return f'<div class="fld{" bad" if err else ""} {cls}"><label for="{id}">{label}</label>{f"<p class=err id={id}-e>{i(chr(97)+chr(108)+chr(101)+chr(114)+chr(116))}{err}</p>" if err else ""}{field}{f"<p class=hint id={id}-h>{hint}</p>" if hint else ""}</div>'
def inp(id,v='',type='text',ph='',x=''): return f'<input id="{id}" name="{id}" type="{type}" value="{E(v)}"{f" placeholder={chr(34)}{E(ph)}{chr(34)}" if ph else ""}{" "+x if x else ""}>'
def sel(id,opts,v='',x=''): return f'<select id="{id}" name="{id}"{" "+x if x else ""}>'+''.join(f'<option{" selected" if o==v else ""}>{E(o)}</option>' for o in opts)+'</select>'
def sw(label,on=True): return f'<input type="checkbox" class="sw" aria-label="{E(label)}"{" checked" if on else ""} data-say="Saved">'
def btn(t,ic='',href='',main=False,small=False,say='',x=''):
    c='btn'+(' main' if main else '')+(' small' if small else ''); w=(i(ic) if ic else '')+t
    return f'<a class="{c}" href="{href}"{" "+x if x else ""}>{w}</a>' if href else f'<button class="{c}" type="{"button" if say else "submit"}"{f" data-say={chr(34)}{E(say)}{chr(34)}" if say else ""}{" "+x if x else ""}>{w}</button>'
def srow(a,b='',c=''): return f'<div class="srow"><div><b>{a}</b>{f"<span class=q>{b}</span>" if b else ""}</div>{c}</div>'
def seg(name,o,wide=False,label='',on=None): return f'<div class="seg{" wide" if wide else ""}" role="radiogroup" aria-label="{label}">'+''.join(f'<label><input type="radio" name="{name}" value="{v}"{" checked" if (v==on if on else k==0) else ""}>{t}</label>' for k,(v,t) in enumerate(o))+'</div>'
def opt(name,val,t,sm='',on=False,extra='',right=''): return f'<label class="opt"><input type="radio" name="{name}" value="{val}"{" checked" if on else ""}{extra}><span><b>{t}</b>{f"<small>{sm}</small>" if sm else ""}</span>{f"<span class=n>{right}</span>" if right else ""}</label>'
def trend(days,S,h=190,label=''): # one column a week. The server draws it: x in percent, y in pixels
    n=len(days); tot=[sum(s[k] for s in S) for k in range(n)]; top=max(10,-(-max(tot)//10)*10); T,B=20,22; y=lambda v:(h-T-B)*v/top; st=100/n; bw=min(5.6,st*.68); g=''
    for k in range(n):
        b=h-B; x=k*st+(st-bw)/2; r=''
        for s in range(5):
            v=y(S[s][k])
            if v>1: r+=f'<rect class="f{s}" x="{x:.2f}%" y="{b-v:.1f}" width="{bw:.2f}%" height="{max(1.5,v-1.5):.1f}" rx="1.5"/>'
            b-=v
        if k in(0,n-1): r+=f'<text class="e" x="{x+bw/2:.2f}%" y="{b-7:.1f}" text-anchor="middle">{tot[k]}</text>'
        tip=f'{days[k]}, {tot[k]} open: '+', '.join(f'{S[s][k]} {SEV[s].lower()}' for s in range(5) if S[s][k])
        g+=f'<g class="co" data-tip="{E(json.dumps([days[k],tot[k]]+[S[s][k] for s in range(5)]))}"><title>{E(tip)}</title><rect class="hit" x="{k*st:.2f}%" y="0" width="{st:.2f}%" height="{h-B}"/>{r}</g>'
        if k%4==0 and k<n-1 or k==n-1: g+=f'<text x="{(x if k==0 else x+bw if k==n-1 else x+bw/2):.2f}%" y="{h-5}" text-anchor="{"start" if k==0 else "end" if k==n-1 else "middle"}">{days[k]}</text>'
    lab='';b=0
    for s in range(5):
        v=S[s][-1]; m=h-B-y(b+v/2); b+=v
        if y(v)>=13: lab+=f'<text x="0" y="{m+4:.1f}"><tspan class="e">{v}</tspan> {SEV[s]}</text>'
    tab='<div class="sr"><table><caption>'+E(label)+'</caption><tr><th>Week</th>'+''.join(f'<th>{x}</th>' for x in SEV)+'</tr>'+''.join('<tr><td>'+d+'</td>'+''.join(f'<td>{S[k][x]}</td>' for k in range(5))+'</tr>' for x,d in enumerate(days))+'</table></div>'
    return f'<div class="plot" data-plot><svg width="100%" height="{h}" role="img" aria-label="{E(label)}"><line class="base" x1="0" x2="100%" y1="{h-B+.5}" y2="{h-B+.5}"/>{g}</svg><svg class="lab" width="76" height="{h}" aria-hidden="true">{lab}</svg></div>{tab}'
def side_form(id,title,body,foot_,back_,action='#'): return f'<dialog class="drawer" id="{id}" aria-labelledby="{id}-t"><form method="post" action="{action}"><div class="dh"><h2 id="{id}-t">{title}</h2><a class="icon-b" href="{back_}" data-shut aria-label="Close">{i("close")}</a></div><div class="db">{body}</div><div class="df">{foot_}</div></form></dialog>'
def panel_page(title,body,foot_,back_,backt,action='#',wide=False): # the same form as a page of its own, for a browser without a script
    return f'{back(back_,backt)}<form class="drawer page-form{" wide" if wide else ""} card" method="post" action="{action}"><div class="dh"><h1>{title}</h1></div><div class="db">{body}</div><div class="df">{foot_}</div></form>'
at={m['name']:m for m in D.MACH}
T=D.TOTAL; TOTALN=sum(T); WAITN=len(D.WAIT); ACCN=len(D.ACC); ATTN=sum(1 for t in D.TODO if t['att'])
WK=[d.strftime('%-d %b') for d in D.WEEKS]
