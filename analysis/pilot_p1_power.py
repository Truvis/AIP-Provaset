"""Sample-size and decision-rule arithmetic for pilot P1 (reviewer hours per accepted check).

Closed-form intervals plus a stratified simulation. No network access and no input files.
Every distributional input here is an ASSUMPTION of this script, not a measurement:
lognormal on-clock hours, the cell weights, the class multipliers, the within-cell spread
and the share of rejects that are not time-outs. The protocol cites the output as INFERENCE.

Run: python3 -I pilot_p1_power.py        (about one minute)
"""
import math
from statistics import NormalDist

import numpy as np

Z90 = 1.6449  # two-sided 90 percent
ND = NormalDist()
rng = np.random.default_rng(20261224)

# Sample design from the protocol: cells and entries per cell.
CELLS = ["A", "B lab", "B other", "C", "D lab", "D other"]
N_CELL = np.array([12, 7, 7, 10, 7, 7])
CAP = 12.0  # an entry is abandoned at 12 on-clock hours
SIG_PLAN = math.log(8 / 3) / 1.2816  # lognormal sigma implied by median 3.0 h and P90 8.0 h


def wilson(k, n, z=Z90):
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return c - h, c + h


def binom_cdf(k, n, p):
    return sum(math.comb(n, i) * p ** i * (1 - p) ** (n - i) for i in range(0, k + 1))


def median_rank_ci(n, conf=0.90):
    """Distribution-free interval for a median: innermost symmetric ranks with coverage >= conf."""
    best = None
    for lo in range(1, n // 2 + 1):
        hi = n - lo + 1
        cov = binom_cdf(hi - 1, n, 0.5) - binom_cdf(lo - 1, n, 0.5)
        if cov >= conf:
            best = (lo, hi, cov)
    return best


def section(title):
    print()
    print("=== " + title + " ===")


section("1. Wilson 90% intervals for the proportions the protocol estimates")
for label, n, ps in [
    ("pooled yield Y, 50 attempted", 50, (0.60, 0.80, 0.88)),
    ("share accepted within 8 h (S8), 50 attempted", 50, (0.50, 0.70)),
    ("class yield, 10 attempted (class C)", 10, (0.50, 0.80)),
    ("class yield, 12 attempted (class A)", 12, (0.50, 0.83)),
    ("class yield, 14 attempted (classes B and D)", 14, (0.50, 0.79)),
    ("auditor overturns, 44 acceptances", 44, (0.05, 0.09, 0.20)),
    ("cell share in the labelled prefix, 300", 300, (0.04, 0.25, 0.45)),
    ("wrong exclusions, 60 rule-excluded entries", 60, (0.05,)),
]:
    for p in ps:
        k = round(p * n)
        lo, hi = wilson(k, n)
        print(f"  {label}: {k}/{n} = {k/n:.2f} -> {lo:.3f} to {hi:.3f} (half-width {0.5*(hi-lo):.3f})")

section("2. Per-class rule 'fewer than half accepted within 8 h': exact binomial error rates")
for n in (10, 12, 14, 20, 24, 30, 34):
    kmax = math.ceil(n / 2) - 1
    row = ", ".join(f"true {p:.1f}: {binom_cdf(kmax, n, p):.3f}" for p in (0.4, 0.5, 0.6, 0.7, 0.8))
    print(f"  n={n}: P(rule fires) at {row}")

section("3. Auditor rule 'more than 10% of about 44 acceptances overturned' (5 or more)")
for p in (0.03, 0.05, 0.10, 0.15, 0.20):
    print(f"  true overturn rate {p:.2f}: P(rule fires) = {1 - binom_cdf(4, 44, p):.2f}")

section("4. Order-statistic 90% interval for a median, as a factor on the estimate")
print(f"  lognormal sigma implied by the plan (median 3.0, P90 8.0): {SIG_PLAN:.4f}; mean/median {math.exp(SIG_PLAN**2/2):.3f}")
for n in (9, 10, 12, 14, 35, 44, 50):
    lo, hi, cov = median_rank_ci(n)
    qlo, qhi = ND.inv_cdf(lo / (n + 1)), ND.inv_cdf(hi / (n + 1))
    print(f"  n={n}: ranks {lo} to {hi} (coverage {cov:.3f}); sigma 0.60: x{math.exp(0.6*qlo):.2f} to x{math.exp(0.6*qhi):.2f}; "
          f"sigma {SIG_PLAN:.2f}: x{math.exp(SIG_PLAN*qlo):.2f} to x{math.exp(SIG_PLAN*qhi):.2f}")

section("5. Censoring: median of ACCEPTED checks under a 12 h abandonment cap (closed form)")
for true_med in (6, 8, 10, 12, 16, 17, 18, 24):
    p_ab = 1 - ND.cdf(math.log(CAP / true_med) / SIG_PLAN)
    med_acc = true_med * math.exp(SIG_PLAN * ND.inv_cdf(0.5 * (1 - p_ab)))
    mu = math.log(true_med)
    a = (math.log(CAP) - mu) / SIG_PLAN
    e_cap = math.exp(mu + SIG_PLAN ** 2 / 2) * ND.cdf(a - SIG_PLAN) + CAP * (1 - ND.cdf(a))
    L = e_cap / ((1 - p_ab) * 0.92)
    print(f"  uncapped median {true_med:>2} h: abandoned {p_ab:.2f}; median of accepted {med_acc:.2f} h; "
          f"hours per attempted entry {e_cap:.2f}; loaded mean L (8% other rejects) {L:.1f} h; entries finishable in 312 h: {312/e_cap:.0f}")


def wquant(x, w, q):
    o = np.argsort(x)
    x, w = x[o], w[o]
    c = np.cumsum(w) / np.sum(w)
    return x[min(int(np.searchsorted(c, q)), len(x) - 1)]


def draw_cell(scale, mult_c, sig, rej, n):
    t = scale * mult_c * np.exp(sig * rng.standard_normal(n))
    r = rng.random(n) < rej            # rejected for a reason other than time, at half the hours
    h = np.where(r, 0.5 * t, t)
    ab = (~r) & (t > CAP)              # abandoned at the cap
    h = np.where(ab, CAP, h)
    return t, h, (~r) & (~ab)


def population(scale, w, mult, sig, rej, m=300000):
    cell = rng.choice(len(CELLS), size=m, p=w)
    t = scale * mult[cell] * np.exp(sig * rng.standard_normal(m))
    r = rng.random(m) < rej
    h = np.where(r, 0.5 * t, t)
    ab = (~r) & (t > CAP)
    h = np.where(ab, CAP, h)
    a = (~r) & (~ab)
    return np.median(t[a]), np.quantile(t[a], 0.9), h.sum() / a.sum(), a.mean()


def scale_for_L(target, *args):
    lo, hi = 0.1, 40.0
    for _ in range(28):
        mid = 0.5 * (lo + hi)
        if population(mid, *args, m=100000)[2] < target:
            lo = mid
        else:
            hi = mid
    return 0.5 * (lo + hi)


def pilots(scale, w, mult, sig, rej, runs=1500):
    out = []
    for _ in range(runs):
        ts, hs, accs, ws = [], [], [], []
        for c in range(len(CELLS)):
            t, h, a = draw_cell(scale, mult[c], sig, rej, N_CELL[c])
            ts.append(t); hs.append(h); accs.append(a); ws.append(np.full(N_CELL[c], w[c] / N_CELL[c]))
        t = np.concatenate(ts); h = np.concatenate(hs); a = np.concatenate(accs); wt = np.concatenate(ws)
        if a.sum() < 3:
            continue
        out.append((wquant(t[a], wt[a], 0.5), wquant(t[a], wt[a], 0.9), np.sum(wt * h) / np.sum(wt * a),
                    np.sum(wt * a), np.sum(wt * (a & (t <= 8.0))), h.sum()))
    return np.array(out)


section("6. Stratified simulation: sampling error and decision error of the pooled rules")
BASE_W = np.array([0.30, 0.10, 0.35, 0.04, 0.05, 0.16])
BASE_M = np.array([0.6, 1.17, 0.9, 2.6, 1.56, 1.2])
print(f"  Kish effective sample size at the base weights: {1.0/np.sum(N_CELL*(BASE_W/N_CELL)**2):.1f} of {N_CELL.sum()}")
SCENARIOS = {
    "base weights, within-cell sigma 0.60, 8% other rejects": (BASE_W, BASE_M, 0.60, 0.08),
    "heavier tail, within-cell sigma 0.90": (BASE_W, BASE_M, 0.90, 0.08),
    "B-heavy weights": (np.array([0.20, 0.08, 0.47, 0.03, 0.04, 0.18]), BASE_M, 0.60, 0.08),
    "no class differences, sigma as planned": (BASE_W, np.ones(6), SIG_PLAN, 0.08),
    "20% other rejects": (BASE_W, BASE_M, 0.60, 0.20),
}
print("  old go: M<=3.0, P90<=8.0, L<=4.5. new go: old go and Y>=0.80.")
print("  old stop: median of accepted >= 8.0. new stop: L>=8.0 or S8<0.50.")
for name, args in SCENARIOS.items():
    print("  " + name)
    for target in (3.4, 4.5, 5.85, 8.0, 10.0):
        sc = scale_for_L(target, *args)
        M0, P0, L0, Y0 = population(sc, *args)
        M, P90, L, Y, S8, tot = pilots(sc, *args).T
        old_go = (M <= 3.0) & (P90 <= 8.0) & (L <= 4.5)
        new_go = old_go & (Y >= 0.80)
        new_stop = (L >= 8.0) | (S8 < 0.50)
        print(f"    true L {L0:5.2f} (M {M0:.2f}, P90 {P0:.2f}, Y {Y0:.2f}): 90% range of L x{np.quantile(L,0.05)/L0:.2f} to x{np.quantile(L,0.95)/L0:.2f}, "
              f"of M x{np.quantile(M,0.05)/M0:.2f} to x{np.quantile(M,0.95)/M0:.2f}; P(old go) {old_go.mean():.2f}, P(new go) {new_go.mean():.2f}; "
              f"P(old stop) {(M >= 8.0).mean():.3f}, P(new stop) {new_stop.mean():.2f}; on-clock hours for 50 entries {tot.mean():.0f}")

section("7. Week 3 versus week 4: smallest detectable ratio with about 22 accepted checks each")
for s in (0.60, SIG_PLAN):
    se = s * math.sqrt(2 / 22)
    print(f"  sigma {s:.2f}: SE of the log ratio {se:.3f}; detectable at 90% two-sided and 80% power: x{math.exp((1.645+0.842)*se):.2f}")

section("8. Cohen's kappa precision (two raters, binary flag, equal rater accuracy)")


def kappa_sim(n, prev, acc, reps=4000):
    ks = []
    for _ in range(reps):
        truth = rng.random(n) < prev
        r1 = np.where(rng.random(n) < acc, truth, ~truth)
        r2 = np.where(rng.random(n) < acc, truth, ~truth)
        po = (r1 == r2).mean()
        pe = r1.mean() * r2.mean() + (1 - r1.mean()) * (1 - r2.mean())
        if pe < 1:
            ks.append((po - pe) / (1 - pe))
    ks = np.array(ks)
    return ks.mean(), np.quantile(ks, 0.05), np.quantile(ks, 0.95)


for label, n, prev, acc in [
    ("frame flag, prevalence 0.20, 300 entries, rater accuracy 0.95", 300, 0.20, 0.95),
    ("frame flag, prevalence 0.20, 120 entries, rater accuracy 0.95", 120, 0.20, 0.95),
    ("frame flag, prevalence 0.20, 60 entries, rater accuracy 0.95", 60, 0.20, 0.95),
    ("rare flag (class C), prevalence 0.05, 300 entries, rater accuracy 0.97", 300, 0.05, 0.97),
    ("auditor versus reviewer, reject prevalence 0.12, 50 entries, accuracy 0.95", 50, 0.12, 0.95),
]:
    m, lo, hi = kappa_sim(n, prev, acc)
    print(f"  {label}: mean kappa {m:.2f}, 90% range {lo:.2f} to {hi:.2f}")

section("9. Capacity, headcount and effort arithmetic")
print("  timed capacity: 4 engineers x 10 days x 6 h =", 4 * 10 * 6, "h; with 3 overflow days each:", 4 * 13 * 6, "h")
print("  annual on-clock hours at 6 h x 230 days:", 6 * 230, "; 1,600 h needs", round(1600 / 230, 2), "h per worked day")
print("  break-even L for 6 engineers and 820 checks in six months:", round(6 * 800 / 820, 2), "h at 1,600 h/yr;", round(6 * 690 / 820, 2), "h at 1,380 h/yr")
for L in (3.0, 4.5, 5.85, 8.0):
    print(f"  engineers for 820 checks in six months at L={L}: {820*L/800:.1f} at 1,600 h/yr, {820*L/690:.1f} at 1,380 h/yr")
lab_h = (30 * 4 * 6 + 300 * 2 * 5 + 150 * 2 * 3 + 60 * 2 * 3) / 60
print(f"  labelling hours (30 calibration x4 at 6 min, 300 prefix x2 at 5 min, 150 screened x2 at 3 min, 60 excluded x2 at 3 min): {lab_h:.0f} h = {lab_h/8:.1f} person-days")
days = {"pilot lead": 16, "detection engineers": 60, "frame labelling": 10, "pipeline engineers": 25, "lab engineer": 15, "auditor": 5, "counsel": 2}
tot = sum(days.values())
print(f"  person-days {tot}; cost {tot*640:,} to {tot*830:,} USD at 640 to 830 USD per day")
print(f"  model cap: 56 entries x 120 USD = {56*120:,} USD; re-run 20 x 120 = {20*120:,} USD")
