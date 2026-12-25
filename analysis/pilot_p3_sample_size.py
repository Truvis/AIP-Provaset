"""P3 device-truth replay: what the stated samples support.

Planning arithmetic for pilot/P3-device-truth-replay.md. Standard library only.
Run: python3 -I analysis/pilot_p3_sample_size.py
All rates fed in are planning assumptions, not measurements.
"""
import math
import random
import statistics

random.seed(20261224)
Z = 1.959964


def wilson(k, n, z=Z):
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return c - h, c + h


def pmf(k, n, p):
    return math.comb(n, k) * p ** k * (1 - p) ** (n - k)


def cdf(k, n, p):
    return sum(pmf(i, n, p) for i in range(0, k + 1)) if k >= 0 else 0.0


def zero_bound(n, alpha=0.05):
    return 1 - alpha ** (1 / n)


def cp_upper(k, n, alpha=0.05):
    lo, hi = 0.0, 1.0
    for _ in range(60):
        mid = (lo + hi) / 2
        if cdf(k, n, mid) > alpha:
            lo = mid
        else:
            hi = mid
    return hi


print("A. Share of predicates correct (arm R1): Wilson 95% intervals")
for n in (60, 40):
    for p in (0.80, 0.70, 0.60):
        k = round(p * n)
        lo, hi = wilson(k, n)
        print(f"  n={n} {k}/{n}: [{lo*100:.1f}, {hi*100:.1f}] half-width {(hi-lo)*50:.1f}")

print("A2. Go at 80% or more, stop below 60%: chance of each reading, independent predicates")
for n in (60, 40):
    kgo = math.ceil(0.80 * n)
    kstop = math.ceil(0.60 * n) - 1
    for p in (0.60, 0.70, 0.75, 0.80, 0.90):
        print(f"  n={n} true {p:.2f}: go {1-cdf(kgo-1,n,p):.3f} stop {cdf(kstop,n,p):.3f}")

print("A3. Same with predicates clustered by feature (beta-binomial): 60 in 22 features, then the floor of 40 in 15")
for sizes in ([3] * 16 + [2] * 6, [3] * 10 + [2] * 5):
    n = sum(sizes)
    kgo = math.ceil(0.80 * n)
    kstop = math.ceil(0.60 * n) - 1
    for icc in (0.3, 0.5):
        deff = 1 + (sum(s * s for s in sizes) / n - 1) * icc
        print(f"  n={n}, ICC {icc}: design effect {deff:.2f}, effective n {n/deff:.0f}")
        for p in (0.60, 0.80):
            s = 1 / icc - 1
            a, b = p * s, (1 - p) * s
            go = stop = 0
            reps = 20000
            for _ in range(reps):
                k = 0
                for m in sizes:
                    pf = random.betavariate(a, b)
                    k += sum(1 for _ in range(m) if random.random() < pf)
                go += k >= kgo
                stop += k <= kstop
            print(f"    true {p:.2f}: go {go/reps:.3f} stop {stop/reps:.3f}")

print("B. False clears")
for p in (0.05, 0.10):
    k = round(p * 960)
    lo, hi = wilson(k, 960)
    print(f"  naive cell-level Wilson {k}/960: half-width {(hi-lo)*50:.1f} points (wrong: cells are not independent)")
for q in (0.10, 0.20):
    rates = sorted(sum(1 for _ in range(60) if random.random() < q) * 8 / 960 for _ in range(20000))
    print(f"  true cell rate {q/2*100:.0f}% (share {q:.2f} of predicates fail half their exposed cells): observed cell rate 95% range [{rates[500]*100:.1f}, {rates[19500]*100:.1f}]")
print("  predicate-level share with one or more false clears, Wilson:")
for k, nn in ((6, 60), (13, 60), (4, 40), (9, 40)):
    lo, hi = wilson(k, nn)
    print(f"    {k}/{nn} = {k/nn*100:.1f}%: [{lo*100:.1f}, {hi*100:.1f}]")
for nn in (60, 40):
    kg = math.floor(0.10 * nn)
    ks = math.floor(0.20 * nn)
    for p in (0.10, 0.20):
        print(f"    n={nn} go at {kg} or fewer, stop at {ks+1} or more; true {p:.2f}: go {cdf(kg,nn,p):.3f} stop {1-cdf(ks,nn,p):.3f}")

print("C. Readable under the recipe (IOS and IOS XE stratum)")
for k, nn in ((34, 40), (10, 12)):
    lo, hi = wilson(k, nn)
    print(f"  Wilson {k}/{nn}: [{lo*100:.1f}, {hi*100:.1f}]")
for stop_line in (0.70, 0.60):
    for nn in (40, 12):
        kgo = math.ceil(0.85 * nn)
        kstop = math.ceil(stop_line * nn) - 1
        print(f"  n={nn} go 85%, stop below {stop_line:.0%}: go when true rate is at the stop line {1-cdf(kgo-1,nn,stop_line):.3f}; stop when true rate is 85% {cdf(kstop,nn,0.85):.3f}")

print("D. Zero events in n trials: one-sided 95% upper bound")
for nn in (2, 5, 20, 30, 60, 150, 300):
    print(f"  0/{nn}: {zero_bound(nn)*100:.1f}%")
print(f"  1/60: {cp_upper(1,60)*100:.1f}%")


def kappa(pairs):
    m = len(pairs)
    po = sum(1 for a, b in pairs if a == b) / m
    pa = sum(a for a, _ in pairs) / m
    pb = sum(b for _, b in pairs) / m
    pe = pa * pb + (1 - pa) * (1 - pb)
    return 1.0 if pe == 1 else (po - pe) / (1 - pe)


def sim_kappa(units, prev, true_k, reps=5000):
    def expected(e):
        po = (1 - e) ** 2 + e ** 2
        pa = prev * (1 - e) + (1 - prev) * e
        pe = pa * pa + (1 - pa) ** 2
        return (po - pe) / (1 - pe)
    lo, hi = 0.0, 0.5
    for _ in range(50):
        mid = (lo + hi) / 2
        if expected(mid) > true_k:
            lo = mid
        else:
            hi = mid
    e = (lo + hi) / 2
    out = []
    for _ in range(reps):
        pairs = []
        for _ in range(units):
            t = 1 if random.random() < prev else 0
            pairs.append((t if random.random() > e else 1 - t, t if random.random() > e else 1 - t))
        out.append(kappa(pairs))
    out.sort()
    return out[int(0.025 * reps)], out[int(0.975 * reps)], sum(1 for k in out if k >= 0.80) / reps


print("E. Cohen's kappa, pass mark 0.80: observed 95% range and chance of passing")
for label, units, prev in (("lab truth, 264 independent units", 264, 0.5), ("partner truth, 66 units", 66, 0.35), ("failure cause, 20 items", 20, 0.4)):
    for tk in (0.70, 0.80, 0.90):
        lo, hi, ppass = sim_kappa(units, prev, tk)
        print(f"  {label}; true {tk:.2f}: [{lo:.2f}, {hi:.2f}], pass {ppass:.2f}")

print("F. Medians: order-statistic 95% interval, lognormal times with sigma 0.8")
for nn in (60, 22, 15):
    best = None
    for l in range(1, nn // 2 + 1):
        u = nn - l + 1
        cov = cdf(u - 1, nn, 0.5) - cdf(l - 1, nn, 0.5)
        if cov >= 0.95:
            best = (l, u, cov)
    l, u, cov = best
    lows, highs = [], []
    for _ in range(4000):
        xs = sorted(random.lognormvariate(0, 0.8) for _ in range(nn))
        lows.append(xs[l - 1])
        highs.append(xs[u - 1])
    print(f"  n={nn}: ranks {l} and {u}, coverage {cov:.3f}, about -{(1-statistics.mean(lows))*100:.0f}% to +{(statistics.mean(highs)-1)*100:.0f}% of the median")

print("G. Effort arithmetic")
roles = {"lead": 22, "engineer A": 40, "engineer B": 18, "collector engineers": 80, "analyst and reviewer": 22, "security engineer": 8, "liaison": 6}
t = sum(roles.values())
print(f"  base {t} person-days, {t/60:.2f} FTE over 60 working days, {t*640:,} to {t*830:,} USD")
print(f"  with 10 contingent: {t+10} person-days, {(t+10)/60:.2f} FTE, {(t+10)*640:,} to {(t+10)*830:,} USD")

print("H. Paired R0 against R1 (exact McNemar, two-sided 5%): smallest count of discordant pairs that can reach significance")
for d in range(3, 9):
    pval = min(1.0, 2 * pmf(d, d, 0.5))
    print(f"  {d} discordant pairs, all one way: p = {pval:.3f}")
