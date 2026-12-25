# Bottom-up cost model. All inputs are either verified list prices or labelled assumptions.
M=1e6
cves_day=760; cves_yr=cves_day*365
print('CVEs/yr at 760/day:',cves_yr)
# price points ($/Mtok in, out)
P={'small (Haiku 5.5 / gpt-6-luna)':(0.10,0.50),'mid (Sonnet 5.6 / gpt-6.2-sol)':(2,10),'Gemini Hydrogen':(1.5,7.5),'upper-mid (Opus 5.6 / Gemini Carbon)':(4,20),'frontier (Fable 5.2 / Mythos 5.2 / gpt-6.3-astra)':(8,40),'open-weight hosted (GLM-5.3 on Together)':(1.26,3.96),'open-weight hosted small (DeepSeek V4.1 Flash)':(0.30,1.20)}
def cost(tok,split_in,p): return tok*(split_in*p[0]+(1-split_in)*p[1])/M
print('\nStage A triage: 8K tokens/CVE, 90/10, all CVEs')
for k,p in P.items(): print(f'  {k:55s} ${cost(8000,0.9,p):.4f}/CVE  ${cost(8000,0.9,p)*cves_yr:,.0f}/yr')
print('\nStage B enrichment: 92.72K tokens/CVE (NIST), 85/15')
for k,p in P.items():
    c=cost(92720,0.85,p)
    print(f'  {k:55s} ${c:.3f}/CVE  all={c*cves_yr:,.0f}/yr  35%={c*cves_yr*0.35:,.0f}/yr  batch50% all={c*cves_yr*0.5:,.0f}')
# Stage C authored checks
kev_low,kev_high=12*52,17*52
print('\nKEV additions/yr',kev_low,kev_high,' authored share 63% ->',round(kev_low*0.63),round(kev_high*0.63))
for n in (kev_low,kev_high):
    a=n*0.63
    llm= a*0.6*10 + a*0.4*120
    print(f'  KEV authored {a:.0f}/yr: LLM ${llm:,.0f}/yr (60% at $10, 40% at $120)')
# predicates
for share in (0.05,0.10):
    for base,label in ((29831,'2026 actual vendor-CNA CVEs'),(0.238*cves_yr,'vendor-CNA share at 760/day')):
        n=base*share
        print(f'  predicates {label} x{share:.0%}: {n:,.0f}/yr  LLM at $2-5: ${n*2:,.0f}-${n*5:,.0f}  review at 20-40 min: {n*20/60:,.0f}-{n*40/60:,.0f} h = {n*20/60/1600:.1f}-{n*40/60/1600:.1f} FTE')
# human review KEV
for n in (kev_low,kev_high):
    a=n*0.63
    print(f'  KEV review {a:.0f} authored/yr at 1-3 h: {a*1:,.0f}-{a*3:,.0f} h = {a/1600:.2f}-{a*3/1600:.2f} FTE; data-only {n-a:.0f} at 10 min = {(n-a)*10/60:,.0f} h')
# backlog
auth=1183
print('\nKEV backlog authored entries',auth)
for h in (1.5,3,8):
    print(f'  at {h} h each: {auth*h:,.0f} h = {auth*h/1600:.1f} person-years')
print('  at nuclei top-author rate 200/yr:',auth/200,'person-years; nuclei MIT templates cover 624 KEV')
# lab
lin,win=0.096,0.188
print('\nLab: per validated check 2 VMs x 3 h: linux $%.2f windows $%.2f'%(2*3*lin,2*3*win))
print('  20 D4s_v5 hosts always-on: $%.0f/mo'%(20*0.192*730))
print('  100 Windows D2s_v5 always-on: $%.0f/mo ; 4h/day: $%.0f/mo'%(100*win*730,100*win*4*30.4))
print('  annual: always-on %.0f ; nightly %.0f'%(12*(20*0.192*730+100*win*730),12*(20*0.192*730+100*win*4*30.4)))
# hosting
for N in (1000,10000,100000):
    full=N*250/1e6*30  # TB/month, 250MB daily
    delta=N*10/1e6*30
    polls=N*12*30
    print(f'  N={N}: full daily {full:.1f} TB/mo, delta 10MB/day {delta:.2f} TB/mo, pointer GETs {polls/1e6:.1f}M/mo = ${polls/1e6*0.36:.2f} R2 class B; metered CDN at $0.02-0.085/GB full: ${full*1000*0.02:,.0f}-${full*1000*0.085:,.0f}/mo')
# signing
print('\nCloudHSM 2 HSMs: $%.0f/yr'%(2380.80*12))
# self-host
print('\n8xH100 Lambda $4.59: $%.0f/mo $%.0f/yr'%(4.59*8*730,4.59*8*8760))
blend=0.85*1.26+0.15*3.96
print('  GLM-5.3 serverless blended 85/15: $%.3f/M ; break-even tokens/mo: %.1fB'%(blend,4.59*8*730/blend/1e3))
print('  pipeline enrichment tokens/mo: all CVEs %.2fB ; 35%% %.2fB'%(92720*cves_yr/12/1e9,92720*cves_yr*0.35/12/1e9))
# single H100 throughput assumption
for tps in (1000,2500):
    for util in (1.0,0.3):
        print(f'  1xH100 $4.89/h at {tps} tok/s aggregate, util {util:.0%}: ${4.89/(tps*3600*util/1e6):.2f}/M tokens')
# incumbents
inc={'Tenable':(999.405,223.669,1995,None,40000),'Qualys':(669.125,117.284,2625,1262,10000),'Rapid7':(859.794,190.660,2613,888,11500)}
print()
for k,(rev,rd,hc,rdhc,cust) in inc.items():
    s=f'{k}: R&D/rev {rd/rev:.1%}; rev/employee ${rev/hc*1000:,.0f}k; rev/customer <${rev/cust*1000:,.1f}k'
    if rdhc: s+=f'; R&D exp per R&D head ${rd/rdhc*1000:,.0f}k; R&D share of heads {rdhc/hc:.0%}'
    print(s)
print('Tenable R&D heads if at Rapid7 cost/head: %.0f ; at blended $150k: %.0f'%(223.669e6/214.7e3,223.669e6/150e3))
# staffing cost
for fte in (5,12,25,38,50):
    print(f'  {fte} FTE: ${fte*215/1000:.1f}M/yr at $215k ; ${fte*93/1000:.1f}M/yr at $93k ; 60/40 blend ${fte*(0.6*215+0.4*93)/1000:.1f}M')
# revenue
print('\nQualys AWS VMDR: 128 hosts $%.1f/host/yr ; 1024 hosts $%.1f/host/yr'%(596*12/128,2352*12/1024))
print('Tenable VM $%.0f/asset/yr; 3yr $%.1f'%(3700/100,9975/300))
for cost_ in (5.4e6,8.2e6):
    for rdshare in (0.22,0.5):
        arr=cost_/rdshare
        print(f'  R&D ${cost_/1e6:.1f}M at {rdshare:.0%} of revenue -> ARR ${arr/1e6:.1f}M = {arr/30:,.0f} assets at $30 = {arr/20000:,.0f} customers at $20k ACV')
