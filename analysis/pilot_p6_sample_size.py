"""Sample-size arithmetic for pilot P6 (design partners). Standard library only, no
network, no input files. Run: python3 -I analysis/pilot_p6_sample_size.py

Prints: Wilson half-widths per partner; pooled half-widths under clustering by
partner; exact binomial operating characteristics of the count rules; order-statistic
coverage for a median of n partner answers; the rule-of-three bound for the redaction
test; approximate precision of Cohen's kappa; and a beta-binomial simulation of the
access decision rule with and without the between-partner interval guard.
All outputs are planning estimates, not measurements."""
import math
import random
import statistics
from math import comb

Z = 1.959964
# one-sided 90% Student t quantiles, keyed by degrees of freedom (partners minus 1)
T90 = {4: 1.533, 5: 1.476, 6: 1.440, 7: 1.415, 8: 1.397, 9: 1.383}


def wilson(p, n, z=Z):
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return c - h, c + h, h


def pmf(k, n, p):
    return comb(n, k) * p ** k * (1 - p) ** (n - k)


def cdf(k, n, p):
    return sum(pmf(i, n, p) for i in range(0, k + 1))


def sf(k, n, p):
    """P(X >= k)."""
    return sum(pmf(i, n, p) for i in range(k, n + 1))


def clopper(k, n, alpha=0.05):
    def solve(f, rising):
        a, b = 0.0, 1.0
        for _ in range(100):
            m = (a + b) / 2
            if (f(m) < alpha / 2) == rising:
                a = m
            else:
                b = m
        return (a + b) / 2
    lo = 0.0 if k == 0 else solve(lambda m: sf(k, n, m), True)
    hi = 1.0 if k == n else solve(lambda m: cdf(k, n, m), False)
    return lo, hi


print("1. Per-partner Wilson 95% half-width, percentage points")
for n in (10, 20, 40):
    print("  n=%2d " % n + "  ".join("at %d%%: +-%.1f" % (100 * p, 100 * wilson(p, n)[2]) for p in (0.3, 0.5, 0.6, 0.8)))

print("2. Pooled share, 20 assets per partner, design effect 1 + 19 x ICC")
for k in (5, 8, 10):
    for icc in (0.2, 0.4, 0.6):
        neff = k * 20 / (1 + 19 * icc)
        print("  partners=%2d ICC=%.1f effective n=%4.1f half-width at 45%%: +-%.0f" % (k, icc, neff, 100 * wilson(0.45, neff)[2]))
print("  more assets per partner, 8 partners, ICC 0.4: " + ", ".join(
    "m=%d effective n=%.1f" % (m, 8 * m / (1 + (m - 1) * 0.4)) for m in (20, 40, 80)))

print("3. Exact 95% intervals for partner counts")
for k, n in ((6, 8), (4, 8), (1, 8), (3, 5), (0, 5)):
    lo, hi = clopper(k, n)
    print("  %d of %d: %.0f%% to %.0f%%" % (k, n, 100 * lo, 100 * hi))

print("4. Count rules by true partner share: P(at least half) and P(at most s)")
for n, s in ((5, 1), (5, 0), (6, 0), (7, 0), (8, 1), (10, 1)):
    need = math.ceil(n / 2)
    print("  n=%2d go>=%d stop<=%d  " % (n, need, s) + "  ".join(
        "p=%.1f go %.1f%% stop %.1f%%" % (p, 100 * sf(need, n, p), 100 * cdf(s, n, p)) for p in (0.1, 0.2, 0.3, 0.5, 0.7)))

print("5. Median of n answers: coverage of the interval between order statistics r and n+1-r")
for n in (5, 8, 10):
    for r in (1, 2):
        cov = sum(pmf(i, n, 0.5) for i in range(r, n - r + 1))
        print("  n=%2d [x(%d), x(%d)] coverage %.1f%%" % (n, r, n - r + 1, 100 * cov))

print("6. Zero misses in N planted items: one-sided 95% upper bound on the miss rate")
for n in (100, 300, 500):
    print("  N=%d: %.2f%%" % (n, 100 * (1 - 0.05 ** (1 / n))))

print("7. Cohen's kappa near 0.70, approximate 95% half-width")
for n in (40, 100, 250):
    pe = 0.25
    po = 0.70 * (1 - pe) + pe
    print("  N=%3d coded units: +-%.2f" % (n, 1.96 * math.sqrt(po * (1 - po) / n) / (1 - pe)))

print("8. Access decision rule, beta-binomial partners, 20 assets each, 20,000 runs")
random.seed(6)


def verdicts(shares, go, stop):
    k = len(shares)
    mean = sum(shares) / k
    half = t_half(shares)
    mid = (go + stop) / 2
    at50 = sum(1 for s in shares if s >= 0.5)
    plain = "go" if (mean >= go and at50 >= math.ceil(k / 2)) else ("stop" if mean < stop else "re")
    guard = "go" if (mean >= go and mean - half >= mid and at50 >= math.ceil(k / 2)) else (
        "stop" if (mean < stop and mean + half < mid) else "re")
    return plain, guard


def t_half(shares):
    k = len(shares)
    return T90[k - 1] * statistics.stdev(shares) / math.sqrt(k)


for label, go, stop, truths in (("devices 60/30", 0.6, 0.3, (0.2, 0.3, 0.45, 0.6, 0.75)),
                                ("hosts 80/50", 0.8, 0.5, (0.4, 0.5, 0.65, 0.8, 0.9))):
    for k in (5, 8):
        for icc in (0.2, 0.4, 0.6):
            cells = []
            for mu in truths:
                a = mu * (1 - icc) / icc
                b = (1 - mu) * (1 - icc) / icc
                tally = {"plain": {"go": 0, "re": 0, "stop": 0}, "guard": {"go": 0, "re": 0, "stop": 0}}
                runs = 20000
                for _ in range(runs):
                    ps = [random.betavariate(a, b) for _ in range(k)]
                    shares = [sum(1 for _ in range(20) if random.random() < p) / 20 for p in ps]
                    plain, guard = verdicts(shares, go, stop)
                    tally["plain"][plain] += 1
                    tally["guard"][guard] += 1
                cells.append("true %.2f: plain go %.1f stop %.1f, guard go %.1f stop %.1f" % (
                    mu, 100 * tally["plain"]["go"] / runs, 100 * tally["plain"]["stop"] / runs,
                    100 * tally["guard"]["go"] / runs, 100 * tally["guard"]["stop"] / runs))
            print("  %s partners=%d ICC=%.1f" % (label, k, icc))
            for c in cells:
                print("    " + c)
