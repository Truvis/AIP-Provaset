import json,sys,collections,datetime
j=json.load(open(sys.argv[1]))
v=j['vulnerabilities']
print('catalogVersion',j.get('catalogVersion'),'dateReleased',j.get('dateReleased'),'count field',j.get('count'),'len',len(v))
print('keys',sorted(v[0].keys()))
ven=collections.Counter(x['vendorProject'] for x in v)
print('top vendors',ven.most_common(12))
top10=sum(c for _,c in ven.most_common(10)); top50=sum(c for _,c in ven.most_common(50)); top25=sum(c for _,c in ven.most_common(25))
print('top10 share %.1f%% top25 %.1f%% top50 %.1f%%'%(100*top10/len(v),100*top25/len(v),100*top50/len(v)),'distinct vendors',len(ven))
def cls(x):
    vp=x['vendorProject'].lower(); p=x['product'].lower()
    if vp=='microsoft':
        if 'exchange' in p or 'sharepoint' in p: return 'authored'
        return 'ms'
    if vp=='apple': return 'apple'
    if 'chromium' in p or (vp=='google' and 'chrome' in p): return 'chromium'
    if vp=='adobe' and ('reader' in p or 'acrobat' in p or 'flash' in p): return 'adobe'
    if vp=='linux' : return 'linux'
    if vp=='mozilla': return 'mozilla'
    if vp in ('android','qualcomm','samsung','arm','mediatek','imagination technologies','unisoc') or 'android' in p or 'pixel' in p or 'mobile' in p or 'chipset' in p: return 'mobile'
    return 'authored'
c=collections.Counter(cls(x) for x in v)
print(c, 'tier0',sum(c[k] for k in ('ms','apple','chromium','adobe','linux','mozilla')))
# detail to show what falls where
print('microsoft total',ven['Microsoft'],'exch/sharepoint',sum(1 for x in v if x['vendorProject']=='Microsoft' and ('exchange' in x['product'].lower() or 'sharepoint' in x['product'].lower())))
print('apple',ven['Apple'],'linux',ven['Linux'],'mozilla',ven['Mozilla'],'adobe total',ven['Adobe'])
print('google products',collections.Counter(x['product'] for x in v if x['vendorProject']=='Google').most_common(10))
print('mobile-ish vendors',{k:ven[k] for k in ('Android','Qualcomm','Samsung','Arm','MediaTek','Imagination Technologies','Unisoc') if k in ven})
# weekly additions
wk=collections.Counter()
for x in v:
    d=datetime.date.fromisoformat(x['dateAdded']); iso=d.isocalendar(); wk[(iso[0],iso[1])]+=1
ks=sorted(wk)
print('last 16 iso weeks',[(k,wk[k]) for k in ks[-16:]])
# last 12 full ISO weeks: today is 2026-12-24 (Thu, ISO week 52). full weeks = 40..51
today=datetime.date(2026,12,24); cw=today.isocalendar()
full=[(2026,w) for w in range(cw[1]-12,cw[1])]
vals=[wk.get(k,0) for k in full]
print('12 full weeks',full[0],full[-1],vals,'min',min(vals),'max',max(vals),'mean %.2f'%(sum(vals)/12))
# per year
yr=collections.Counter(x['dateAdded'][:4] for x in v)
print('by year',sorted(yr.items()))
n26=yr['2026']; days=(today-datetime.date(2026,1,1)).days+1
print('2026 additions',n26,'per week %.1f'%(n26/(days/7)))
# 2026 weekly distribution
w26=[wk.get((2026,w),0) for w in range(1,cw[1])]
import statistics
print('2026 weeks 1..51: mean %.1f median %s min %s max %s'%(statistics.mean(w26),statistics.median(w26),min(w26),max(w26)))
# last 26 / 52 weeks
print('last 26 full weeks mean %.1f'%statistics.mean(w26[-26:]),'last 4 mean %.1f'%statistics.mean(w26[-4:]))
