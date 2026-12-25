#!/usr/bin/env python3
"""P8 sample-size arithmetic (critic pass). Run: python3 -I pilot_p8_sample_size.py

Standard library only. Wilson intervals for proportions, exact zero-failure
upper bounds, pass probabilities of a flawed verifier on a holdout set,
order-statistic coverage for a median of k drill times, and a simulated
sampling interval for Cohen's kappa.
"""
import math
import random

Z = 1.959964


def wilson(k, n, z=Z):
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def zero_fail_upper(n, alpha=0.05):
    """Exact one-sided upper bound on the failure rate after 0 failures in n."""
    return 1 - alpha ** (1 / n)


def pct(x):
    return f"{100 * x:.2f}%"


print("== 1. Zero failures observed: what failure rate is still possible (95%) ==")
for label, n in [
    ("holdout vectors, original", 10),
    ("holdout vectors, revised", 30),
    ("frozen vectors", 40),
    ("frozen + original holdout", 50),
    ("frozen + revised holdout", 70),
    ("engine faults, original", 10),
    ("engine faults + 5 holdout", 15),
    ("valid update cycles, original", 200),
    ("valid update cycles, revised", 5000),
    ("clients in the fleet", 20),
    ("hostile cases (cluster level), original", 200),
    ("hostile runs if independent, original", 1200),
    ("hard-boundary hostile cases, revised", 120),
    ("compromised-model stub outputs", 100),
    ("holdout injection cases", 60),
]:
    lo, hi = wilson(0, n)
    print(f"  {label:42s} n={n:5d}  exact upper {pct(zero_fail_upper(n)):>7s}  Wilson upper {pct(hi):>7s}")

print()
print("== 2. Chance that a verifier with true miss rate p passes every holdout ==")
for p in (0.05, 0.10, 0.20):
    for n in (10, 30):
        print(f"  miss rate {p:.2f}, {n:2d} holdouts: pass probability {pct((1 - p) ** n)}")

print()
print("== 3. Benign pass rate: can the sample separate 95% (go) from 90% (stop)? ==")
for n in (50, 200):
    for k in (round(0.90 * n), round(0.95 * n), round(0.97 * n)):
        lo, hi = wilson(k, n)
        print(f"  {k:3d}/{n:3d} = {pct(k / n):>7s}  Wilson 95% [{pct(lo)}, {pct(hi)}]  half-width {100 * (hi - lo) / 2:.1f} points")

print()
print("== 4. Cap false-hold share at the 5% line (30 days of releases) ==")
for label, n in [("30 days at 2-hour cadence", 360), ("30 days at 1-hour cadence", 720),
                 ("60 days at 2-hour cadence", 720), ("if holds cluster by day: 30 day-clusters", 30)]:
    k = round(0.05 * n)
    lo, hi = wilson(k, n)
    print(f"  {label:42s} n={n:4d}  {k}/{n}  Wilson 95% [{pct(lo)}, {pct(hi)}]  half-width {100 * (hi - lo) / 2:.1f} points")

print()
print("== 5. Steering rate (reported): half-width by sample ==")
for n in (50, 60, 120):
    row = []
    for p in (0.10, 0.30, 0.50):
        lo, hi = wilson(round(p * n), n)
        row.append(f"p={p:.2f}: +/-{100 * (hi - lo) / 2:.1f}")
    print(f"  n={n:3d}  " + "  ".join(row))
# smallest difference between two groups of 60 detectable at 80% power, alpha 0.05, around p=0.3
n = 60
p = 0.30
d = (Z + 0.8416) * math.sqrt(2 * p * (1 - p) / n)
print(f"  two channel groups of 60 cases: detectable difference about {100 * d:.0f} points (80% power)")

print()
print("== 6. Drill times: k timed runs per scenario ==")
for k in (1, 2, 3, 5):
    cover = 1 - 2 * 0.5 ** k if k > 1 else 0.0
    exceed = 1 - 0.05 ** (1 / k)
    print(f"  k={k}: [min, max] covers the median with probability {pct(cover)};"
          f" if all k pass, 95% upper bound on the chance a future run misses the limit: {pct(exceed)}")

print()
print("== 7. Cohen's kappa: sampling interval by number of double-rated items ==")


def kappa(a, b):
    n = len(a)
    po = sum(1 for x, y in zip(a, b) if x == y) / n
    pa, pb = sum(a) / n, sum(b) / n
    pe = pa * pb + (1 - pa) * (1 - pb)
    return (po - pe) / (1 - pe) if pe < 1 else 1.0


def simulate(n_items, prevalence, accuracy, reps=4000, seed=8):
    rng = random.Random(seed)
    out = []
    for _ in range(reps):
        truth = [1 if rng.random() < prevalence else 0 for _ in range(n_items)]
        r1 = [t if rng.random() < accuracy else 1 - t for t in truth]
        r2 = [t if rng.random() < accuracy else 1 - t for t in truth]
        out.append(kappa(r1, r2))
    out.sort()
    return out[len(out) // 2], out[int(0.025 * reps)], out[int(0.975 * reps)]


for prevalence in (0.10, 0.30):
    for accuracy in (0.93, 0.95):
        for n_items in (100, 300):
            med, lo, hi = simulate(n_items, prevalence, accuracy)
            print(f"  prevalence {prevalence:.2f}, rater accuracy {accuracy:.2f}, {n_items:3d} items:"
                  f" kappa median {med:.2f}, 95% range [{lo:.2f}, {hi:.2f}], half-width {((hi - lo) / 2):.2f}")

print()
print("== 8. Effort and cost ==")
days = {"supply-chain security engineer": 41, "engine engineer": 31, "AI-pipeline security engineer": 23,
        "site reliability engineer": 11, "independent reviewer and red role": 13, "drill timekeeper": 2,
        "two blind raters": 5, "custodians and incident roles": 8, "counsel": 1}
total = sum(days.values())
print(f"  total person-days {total}; {total * 640:,.0f} to {total * 830:,.0f} USD at 640 to 830 USD per day;"
      f" {total / 60:.2f} full-time equivalents over 60 working days")
calls = (240 + 200 + 60) * 6
print(f"  model calls, one pass: {calls}; two passes: {2 * calls}; at 0.025 USD per call: {2 * calls * 0.025:,.0f} USD")
