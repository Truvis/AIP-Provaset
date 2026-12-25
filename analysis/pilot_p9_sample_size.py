"""P9 critic arithmetic: what the samples behind P9's inputs and its own agreement
statistic can support. Run: python3 -I analysis/pilot_p9_sample_size.py
No network access, no project data read. Seeded; simulation figures move in the second decimal between seeds.
"""
import math, random, statistics
random.seed(20261224)

def wilson(k, n, z=1.959964):
    p = k / n
    d = 1 + z*z/n
    c = (p + z*z/(2*n)) / d
    h = z*math.sqrt(p*(1-p)/n + z*z/(4*n*n)) / d
    return c-h, c+h

print("== 1. Wilson 95% intervals for P6 commitment counts that P9 consumes")
for k, n in [(3,8),(1,8),(4,8),(3,5),(3,10),(0,8),(6,8)]:
    lo, hi = wilson(k, n)
    print(f"  {k}/{n}: {100*lo:.1f}% to {100*hi:.1f}%  half-width {50*(hi-lo):.1f} points")

print("== 2. Order-statistic interval for a median (price or assets per customer) at n partners")
def binom_cdf(k, n, p=0.5):
    return sum(math.comb(n,i)*p**i*(1-p)**(n-i) for i in range(0,k+1))
for n in (5, 8, 10):
    for r in range(1, n//2+1):
        s = n + 1 - r
        cov = binom_cdf(s-1, n) - binom_cdf(r-1, n)
        print(f"  n={n}: [x({r}), x({s})] covers the median with probability {cov:.3f}")

print("== 3. Cohen's kappa precision for two mappers, three states")
def simulate_kappa(n, true_kappa, marg=(0.5,0.4,0.1), reps=20000):
    # rater 2 copies rater 1 with prob q, else draws independently from marginals
    # under this model kappa = q
    q = true_kappa
    states = [0,1,2]
    out = []
    for _ in range(reps):
        a = random.choices(states, marg, k=n)
        b = [x if random.random() < q else random.choices(states, marg)[0] for x in a]
        po = sum(1 for x, y in zip(a, b) if x == y) / n
        pa = [a.count(s)/n for s in states]; pb = [b.count(s)/n for s in states]
        pe = sum(x*y for x, y in zip(pa, pb))
        if pe >= 1: continue
        out.append((po-pe)/(1-pe))
    out.sort()
    return out
for n in (30, 60, 90, 180, 270):
    for tk in (0.60, 0.80, 0.90):
        ks = simulate_kappa(n, tk, reps=6000)
        lo = ks[int(0.025*len(ks))]; hi = ks[int(0.975*len(ks))]
        p_pass = sum(1 for k in ks if k >= 0.80)/len(ks)
        print(f"  n={n:3d} true kappa {tk:.2f}: 95% of observed values {lo:.2f} to {hi:.2f} (half-width {0.5*(hi-lo):.2f}); P(observed >= 0.80) = {p_pass:.2f}")

print("== 3b. Same with skewed marginals (most lines go): 0.8/0.15/0.05")
for n in (90, 270):
    for tk in (0.60, 0.80):
        ks = simulate_kappa(n, tk, marg=(0.8,0.15,0.05), reps=6000)
        lo = ks[int(0.025*len(ks))]; hi = ks[int(0.975*len(ks))]
        p_pass = sum(1 for k in ks if k >= 0.80)/len(ks)
        print(f"  n={n:3d} true kappa {tk:.2f}: {lo:.2f} to {hi:.2f} (half-width {0.5*(hi-lo):.2f}); P(observed >= 0.80) = {p_pass:.2f}")


print("== 3c. Pass chance for a dry-run kappa line at 0.85, two mappers, three states (0.5/0.4/0.1)")
for n in (90, 180, 270):
    for tk in (0.75, 0.80, 0.90, 0.95):
        ks = simulate_kappa(n, tk, reps=6000)
        print(f"  n={n:3d} true kappa {tk:.2f}: P(observed >= 0.85) = {sum(1 for k in ks if k >= 0.85)/len(ks):.2f}")

print("== 4. P1's loaded mean L: what 50 timed entries support (lognormal, median 3.0, P90 8.0)")
sigma = math.log(8.0/3.0)/1.2815515655
mu = math.log(3.0)
print(f"  sigma {sigma:.3f}; lognormal mean {math.exp(mu+sigma*sigma/2):.2f} h")
def boot_mean_interval(n, reps=4000, boots=400):
    widths=[]; los=[]; his=[]
    for _ in range(reps//10):
        x=[random.lognormvariate(mu, sigma) for _ in range(n)]
        m=statistics.fmean(x)
        bs=sorted(statistics.fmean(random.choices(x,k=n)) for _ in range(boots))
        lo=bs[int(0.05*boots)]; hi=bs[int(0.95*boots)-1]
        los.append(lo/m); his.append(hi/m)
    return statistics.median(los), statistics.median(his)
for n in (44, 50):
    lo, hi = boot_mean_interval(n)
    print(f"  n={n}: bootstrap 90% interval of the mean is about {lo:.2f} to {hi:.2f} times the estimate")
print("  engineers for 820 checks in 6 months = 820 x L / (1,600 x 0.5):")
for L in (1.5, 3.0, 4.5, 6.0, 8.0):
    e = 820*L/800
    print(f"    L={L}: {e:.1f} engineers; versus 6 planned: {e-6:+.1f}; six-month cost of the difference {abs(e-6)*0.5*166/1000:.2f}M to {abs(e-6)*0.5*215/1000:.2f}M USD")
lo, hi = 0.80, 1.22
print(f"  at L=4.5 with interval x{lo} to x{hi}: {820*4.5*lo/800:.1f} to {820*4.5*hi/800:.1f} engineers")

print("== 5. G04 arithmetic the protocol quotes or needs")
for staff in (32, 39):
    print(f"  two-quarter slip at {staff} R&D staff: {staff*0.5*166/1000:.2f}M to {staff*0.5*215/1000:.2f}M USD")
for months, fy in ((24, 10+16+39), (48, 10+16+39+39*2), (60, 10+16+39+39*3)):
    print(f"  R&D-only to month {months}: {fy} FTE-years; loaded {fy*166/1000:.1f}M to {fy*215/1000:.1f}M; cash basis {fy*132.8/1000:.1f}M to {fy*170/1000:.1f}M USD")
print(f"  blended cash cost per head: 0.6*170 + 0.4*77 = {0.6*170+0.4*77:.1f}k; loaded blend 0.6*215+0.4*93 = {0.6*215+0.4*93:.1f}k")
print("  recurring revenue 13M to 17M (G04, R&D at 50% of revenue) reached at month B with first sale at month 12:")
for B in (36, 48, 60):
    sell = B-12
    for arr in (13e6, 17e6):
        cust = arr/20000
        print(f"    B={B}: {cust:.0f} customers at 20k USD in {sell} months = {cust/sell:.0f} net new customers a month")
print("  first tranche: 10 FTE-years = %.2fM to %.2fM; R&D spent by month 3 at 20 FTE = %.2fM to %.2fM" % (10*166/1000, 10*215/1000, 5*166/1000, 5*215/1000))

print("== 6. Pilot envelope (person-day totals as read from pilot/*.md at 23:16 UTC, 2026-12-24)")
pd = {"P1":133,"P2":65,"P3":194,"P4":152,"P5":113,"P6":146,"P7":90,"P8":135,"P9":95}
tot = sum(pd.values())
print(f"  total {tot} person-days = {tot/60:.1f} FTE over 60 working days; envelope 8 FTE = 480 person-days; ratio {tot/480:.2f}")
print(f"  people cost {tot*640/1e6:.2f}M to {tot*830/1e6:.2f}M USD; G04 R&D staffing for months 0 to 3 (5 FTE-years) {5*166/1000:.2f}M to {5*215/1000:.2f}M USD")
print(f"  P9 alone: {pd['P9']} person-days = {pd['P9']*640:,} to {pd['P9']*830:,} USD")
