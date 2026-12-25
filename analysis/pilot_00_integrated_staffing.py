#!/usr/bin/env python3
"""Integrated staffing, schedule-capacity and budget arithmetic for the nine pilots.

Run:  python3 -I analysis/pilot_00_integrated_staffing.py

Inputs are the role lines of pilot/P1 ... pilot/P9 as read on 2026-12-24.
Person-day totals per role line are the protocols' own figures.  The split of
each line over weeks 1 to 12 is the programme lead's allocation from each
protocol's week plan (an ESTIMATE; the protocols give week ranges, not daily
bookings).  Nothing here is measured.

A "seat" is one named person, or a fixed group of n people who are
interchangeable inside one pilot.  The check is: seat load in any week must
not exceed 5 days times its head count.
"""
import json
from collections import defaultdict

WEEKS = range(1, 13)
DAYS = 60                      # 12 weeks x 5 working days
RATE_LOW, RATE_HIGH = 640, 830  # USD per person-day (task constraint)
ENVELOPE_FTE = 8

# Function rows.  R1..R8 mirror the months 0 to 6 staffing rows in
# notes/gap-04 section 4 (FTE there: feed 4, engine and collectors 6,
# detection 2, AI pipeline 2, lab and SRE 2, security 1, legal 0.5,
# product 3).  X1..X7 are roles that table does not hold.
FUNC = {
    "R1": ("Detection research and review", 2.0),
    "R2": ("AI pipeline engineering", 2.0),
    "R3": ("Feed and data engineering", 4.0),
    "R4": ("Engine, collectors and network engineering", 6.0),
    "R5": ("Lab and site reliability", 2.0),
    "R6": ("Security engineering", 1.0),
    "R7": ("Legal lead and custodian (in house)", 0.5),
    "R8": ("Product, research and design", 3.0),
    "X1": ("Human raters, curators and auditor", None),
    "X2": ("Business development and partner liaison", None),
    "X3": ("Finance and go-to-market", None),
    "X4": ("Programme lead", None),
    "X5": ("Independent external reviewers and timekeeper", None),
    "X6": ("Sponsor and key custodians", None),
    "X7": ("Counsel days listed inside protocols", None),
}

# (pilot, role line, function, seat, heads, {week: person-days}, build-overlap days, package)
# package is used only for the staged option: "core" stays in weeks 1 to 12.
L = []


def add(pilot, role, func, seat, heads, alloc, overlap=0.0, pkg="core"):
    L.append(dict(pilot=pilot, role=role, func=func, seat=seat, heads=heads,
                  alloc=alloc, overlap=overlap, pkg=pkg))


# ---- P1 reviewer hours (133) ----
add("P1", "Pilot lead (principal detection engineer)", "R1", "DE-P1-lead", 1, {1: 4, 2: 4, 3: 2.5, 4: 2.5, 5: 3})
add("P1", "Detection engineers x4, author and review", "R1", "DE-P1-x4", 4, {1: 4, 2: 4, 3: 20, 4: 20, 5: 12})
add("P1", "Frame labelling, same four engineers", "R1", "DE-P1-x4", 4, {1: 6, 2: 4})
add("P1", "AI pipeline engineers x2", "R2", "AI-P1-x2", 2, {1: 10, 2: 10, 3: 2.5, 4: 2.5}, overlap=25)
add("P1", "Lab engineer", "R5", "LAB-P1", 1, {1: 4, 2: 4, 3: 3, 4: 3, 5: 1})
add("P1", "Independent acceptance auditor", "X1", "AUD-P1", 1, {5: 5})
add("P1", "Counsel", "X7", "COUNSEL", 2, {1: 1, 2: 1})

# ---- P2 extraction audit (65) ----
add("P2", "Pilot lead (detection engineer)", "R1", "DE-P2-lead", 1, {1: 3, 2: 3, 3: 1, 4: 0.5, 5: 0.5, 6: 0.5, 7: 3.5})
add("P2", "Data engineer", "R3", "DATA-P2", 1, {1: 4, 2: 5, 3: 1, 4: 1, 7: 2})
add("P2", "Raters x2", "X1", "RATERS-P2", 2, {2: 3, 3: 7, 4: 7, 5: 7, 6: 7, 7: 3})
add("P2", "Adjudicator (senior detection engineer)", "R1", "DE-P2-adj", 1, {3: 2, 7: 3})
add("P2", "Counsel", "X7", "COUNSEL", 2, {2: 1})

# ---- P3 device-truth replay (196) ----
add("P3", "Lead and adjudicator", "R1", "LEAD-P3", 1,
    {1: 3.5, 2: 3, 3: 1.5, 4: 1, 5: 1.5, 6: 2, 7: 2, 8: 1.5, 9: 1, 10: 1.5, 11: 1.5, 12: 2})
add("P3", "Network engineer A", "R4", "NET-A", 1, {2: 5, 3: 5, 4: 5, 5: 5, 6: 3, 7: 3, 8: 3, 9: 4, 10: 4, 11: 2, 12: 1})
add("P3", "Network engineer B", "R4", "NET-B", 1, {2: 2, 3: 2, 4: 1, 5: 2, 6: 3, 7: 2, 8: 1, 9: 2, 10: 2, 11: 1})
add("P3", "Collector engineers x2", "R4", "COLL-x2", 2, {2: 6, 3: 8, 4: 8, 5: 10, 6: 10, 7: 10, 8: 8, 9: 10, 10: 10})
add("P3", "Detection analyst and reviewer", "R1", "DE-P3-rev", 1, {2: 1.5, 3: 3.5, 4: 4, 5: 4, 8: 3, 9: 5, 11: 1})
add("P3", "Security engineer", "R6", "SEC-2", 1, {5: 1, 6: 1.5, 7: 1.5, 8: 1.5, 9: 1.5, 10: 1})
add("P3", "Design-partner liaison", "X2", "BD", 1, {3: 0.5, 4: 1, 5: 1, 6: 1, 7: 1, 8: 0.5, 9: 0.5, 10: 0.5})

# ---- P4 data-plane spikes (152) ----
add("P4", "Pilot lead (principal engineer)", "R3", "LEAD-P4", 1,
    {1: 2.5, 2: 1, 3: 1, 4: 1, 5: 2, 6: 1.5, 7: 0.5, 8: 0.5, 9: 0.5, 10: 0.5, 11: 1.5, 12: 1.5})
add("P4", "Windows data engineer", "R3", "DATA-WIN", 1,
    {1: 3, 2: 5, 3: 5, 4: 5, 5: 5, 6: 4, 7: 4, 8: 4, 9: 2, 11: 1}, overlap=38)
add("P4", "Windows lab engineer", "R5", "LAB-WIN", 1, {1: 5, 2: 5, 3: 4, 4: 4, 5: 4, 6: 1, 7: 2, 8: 3, 9: 1, 11: 1})
add("P4", "Linux data engineer", "R3", "DATA-LIN", 1, {1: 3, 2: 5, 3: 5, 4: 5, 5: 5, 6: 3}, overlap=26)
add("P4", "Linux lab engineer", "R5", "LAB-LIN", 1, {1: 4, 2: 4, 3: 3, 4: 2, 5: 2, 6: 1})
add("P4", "Raters x2", "X1", "RATERS-P4", 2, {5: 8, 6: 5.5, 9: 3, 10: 5, 11: 3, 12: 1.5})
add("P4", "Legal liaison", "R7", "LEGAL-LEAD", 1, {1: 1, 2: 1})

# ---- P5 product identity (113) ----
add("P5", "Pilot lead, analyst and adjudicator", "R3", "LEAD-P5", 1,
    {1: 3, 2: 3, 3: 2, 4: 1, 5: 1, 6: 2, 7: 1, 8: 1, 9: 2, 10: 1.5, 11: 2.5})
add("P5", "Data engineer", "R3", "DATA-P5", 1, {1: 4, 2: 5, 3: 4, 4: 1, 10: 2})
add("P5", "Raters A and B", "X1", "RATERS-P5", 2, {3: 4, 4: 8, 5: 9, 6: 9, 7: 8, 8: 8, 9: 6, 10: 2})
add("P5", "Curators x2", "X1", "CUR-P5", 2, {7: 5, 8: 5, 9: 5, 10: 3})
add("P5", "Partner and legal liaison", "X2", "BD", 1, {1: 2, 2: 2, 3: 1})

# ---- P6 design partners (146) ----
add("P6", "Pilot lead (product manager)", "R8", "LEAD-P6", 1,
    {1: 3, 2: 3, 3: 4, 4: 4, 5: 3, 6: 3.5, 7: 3.5, 8: 3.5, 9: 3.5, 10: 3, 11: 3, 12: 3})
add("P6", "Second researcher and blind coder", "R8", "RES-P6", 1,
    {1: 1, 2: 2, 4: 2, 5: 2, 6: 3, 7: 3, 8: 3.5, 9: 3.5, 10: 3, 11: 3, 12: 2})
add("P6", "Network and systems engineer", "R4", "NET-P6", 1,
    {1: 5, 2: 5, 3: 2, 4: 2, 5: 2, 6: 2, 7: 2, 8: 2, 9: 2, 10: 2, 11: 1, 12: 1})
add("P6", "Business development or founder", "X2", "BD", 1,
    {1: 3, 2: 3, 3: 3, 4: 3, 5: 3, 6: 2, 7: 2, 8: 0.5, 9: 0.5, 10: 1, 11: 1})
add("P6", "Counsel", "X7", "COUNSEL", 2, {2: 1, 3: 1, 4: 1.5, 5: 1.5, 6: 1, 7: 1, 9: 0.5, 10: 0.5})
add("P6", "Product designer", "R8", "DESIGN", 1, {1: 4, 2: 4})
add("P6", "Security and privacy reviewer", "R6", "SEC-2", 1, {1: 2, 2: 3, 6: 0.5, 7: 0.5, 8: 1, 9: 1})
add("P6", "Finance analyst", "X3", "FIN-LEAD", 1, {10: 1.5, 11: 1.5, 12: 1})

# ---- P7 legal and provider gates (90) ----
add("P7", "Legal lead", "R7", "LEGAL-LEAD", 1, {w: 2.5 for w in WEEKS})
add("P7", "Register raters x2", "X1", "RATERS-P7", 2, {1: 6, 2: 6, 3: 6, 4: 4, 5: 4})
add("P7", "Custodian", "R7", "CUSTODIAN", 1, {1: 2, 2: 0.5, 11: 0.5})
add("P7", "Data-plane lead", "R3", "LEAD-P4", 1, {1: 2.5, 2: 2.5, 4: 0.5, 10: 0.5})
add("P7", "AI pipeline lead", "R2", "AI-SEC", 1, {1: 2, 2: 1.5, 4: 1, 8: 0.5})
add("P7", "Lab lead", "R5", "LEAD-P3", 1, {1: 1.5, 2: 2, 5: 1, 8: 0.5})
add("P7", "Product lead", "R8", "LEAD-P6", 1, {1: 2, 2: 2, 3: 1, 8: 1})
add("P7", "Security lead", "R6", "SEC-2", 1, {1: 2.5, 2: 1.5, 11: 3})
add("P7", "Sponsor", "X6", "SPONSOR", 1, {1: 1, 11: 1})

# ---- P8 content supply chain (135) ----
add("P8", "Supply-chain security engineer (owner)", "R6", "SEC-1", 1,
    {1: 4, 2: 4, 3: 4, 4: 3.5, 5: 3, 6: 3, 7: 4, 8: 3, 9: 4, 10: 4, 11: 2.5, 12: 2}, overlap=20)
add("P8", "Engine engineer", "R4", "ENGINE", 1,
    {2: 4, 3: 5, 4: 5, 5: 5, 6: 4, 7: 2, 8: 2, 9: 0.5, 10: 0.5, 11: 2, 12: 1}, overlap=25)
add("P8", "AI-pipeline security engineer", "R2", "AI-SEC", 1, {3: 4, 4: 4, 5: 4, 6: 4, 7: 3, 8: 3, 11: 1})
add("P8", "Site reliability engineer", "R5", "SRE", 1, {2: 1, 3: 2, 4: 2, 5: 1, 7: 1, 9: 2, 10: 2})
add("P8", "Independent reviewer", "X5", "REVIEWER-P8", 1, {1: 3, 4: 1, 8: 4, 9: 2, 10: 2, 12: 1})
add("P8", "Drill timekeeper", "X5", "TIMEKEEPER", 1, {9: 1, 10: 1})
add("P8", "Blind raters x2", "X1", "RATERS-P2", 2, {8: 5})
add("P8", "Key custodians and incident roles", "X6", "KEY-CUSTODIANS", 5, {7: 3, 9: 2.5, 10: 2.5})
add("P8", "Counsel", "X7", "COUNSEL", 2, {7: 1})

# ---- P9 financial model and decision (95) ----
add("P9", "Finance lead", "X3", "FIN-LEAD", 1,
    {1: 2, 2: 3, 3: 4, 4: 4, 5: 4, 6: 2, 7: 2, 8: 2, 9: 2, 10: 2.5, 11: 2, 12: 2.5})
add("P9", "Programme lead", "X4", "PROG-LEAD", 1,
    {1: 2, 2: 4, 3: 1, 4: 1, 5: 1, 6: 1, 7: 1, 8: 1, 9: 1, 10: 2.5, 11: 1.5, 12: 3})
add("P9", "Second analyst", "X3", "ANALYST-2", 1, {2: 2, 10: 1, 11: 5, 12: 4})
add("P9", "Function leads (headcount estimates)", "X3", "FUNC-LEADS", 4, {3: 4, 4: 4})
add("P9", "Go-to-market adviser", "X3", "GTM", 1, {2: 1, 3: 3, 4: 3, 5: 1, 11: 1, 12: 1})
add("P9", "Outside reviewer", "X5", "OUTSIDE-REV", 1, {2: 2, 11: 1, 12: 4})
add("P9", "Sponsor", "X6", "SPONSOR", 1, {1: 0.5, 2: 1.5, 4: 1, 5: 0.5, 10: 0.5, 12: 1})
add("P9", "Counsel", "X7", "COUNSEL", 2, {11: 1})

PROTOCOL_TOTALS = {"P1": 133, "P2": 65, "P3": 196, "P4": 152, "P5": 113,
                   "P6": 146, "P7": 90, "P8": 135, "P9": 95}

# Non-people cost per pilot, USD (low, high), as each protocol states it.
NONPEOPLE = {
    "P1": (4000, 8000, "model API 3,000 expected, 7,000 cap; lab compute under 1,000"),
    "P2": (1000, 3000, "model calls under 100; open-weight inference 500 to 2,000"),
    "P3": (14500, 38500, "CML licence 5,000 to 15,000; two devices 8,000 to 20,000; compute and model calls"),
    "P4": (2000, 5000, "cloud VMs, RHEL, Windows Enterprise and Intune seats"),
    "P5": (2000, 6500, "counsel on data agreement 2,000 to 6,000; tooling under 500"),
    "P6": (15000, 40000, "counsel beyond P7, travel, e-signature, storage"),
    "P7": (70000, 180000, "outside counsel 140 to 200 h at 500 to 900 USD/h"),
    "P8": (4000, 31400, "tokens, keys, origins, CI 4,000 to 9,000; external reviewer up to 20,000; HSM month 2,400"),
    "P9": (0, 20000, "outside finance or go-to-market adviser days"),
}

# Contingent effort named in the protocols and falling inside weeks 1 to 12.
CONTINGENT = {
    "P1 re-run, weeks 7 to 8": 27,
    "P2 extension, weeks 8 to 9": 14,
    "P2 third rater": 10,
    "P2 100-advisory re-test": 25,
    "P3 ASA extension, week 11": 10,
    "P4 third rater": 8,
    "P4 Linux rerun, two distributions": 16,
    "P5 separate adjudicator": 5,
}

# P3 work packages (pilot/P3, "By work package, for rescaling").
P3_PACKAGES = {"lab replay": 101, "partner replay and lowering": 23,
               "first-platform collector": 49, "ASA marginal": 23}


def main():
    out = {}
    # 1. totals per pilot must equal the protocols
    per_pilot = defaultdict(float)
    for r in L:
        per_pilot[r["pilot"]] += sum(r["alloc"].values())
    for p, t in PROTOCOL_TOTALS.items():
        assert abs(per_pilot[p] - t) < 1e-9, (p, per_pilot[p], t)
    total = sum(per_pilot.values())
    assert total == sum(PROTOCOL_TOTALS.values()) == 1125
    out["total_person_days"] = total
    out["avg_fte"] = round(total / DAYS, 2)
    out["people_cost_usd"] = [total * RATE_LOW, total * RATE_HIGH]

    # 2. by function: person-days, average and peak FTE
    f_days = defaultdict(float)
    f_week = defaultdict(lambda: defaultdict(float))
    for r in L:
        for w, d in r["alloc"].items():
            f_days[r["func"]] += d
            f_week[r["func"]][w] += d
    rows = []
    for k, (name, plan) in FUNC.items():
        peak_w = max(WEEKS, key=lambda w: f_week[k][w])
        rows.append(dict(key=k, role=name, person_days=f_days[k],
                         avg_fte=round(f_days[k] / DAYS, 2),
                         peak_fte=round(f_week[k][peak_w] / 5, 1), peak_week=peak_w,
                         gap04_fte_months_0_6=plan))
    out["by_function"] = rows

    # 3. programme load per week
    wk = {w: sum(r["alloc"].get(w, 0) for r in L) for w in WEEKS}
    out["week_person_days"] = wk
    out["week_fte"] = {w: round(v / 5, 1) for w, v in wk.items()}
    rd = sum(v for k, v in f_days.items() if k.startswith("R"))
    non_rd = total - rd
    out["rd_rows_person_days"] = rd
    out["rd_rows_avg_fte"] = round(rd / DAYS, 2)
    out["non_rd_person_days"] = non_rd
    wk_rd = {w: sum(r["alloc"].get(w, 0) for r in L if r["func"].startswith("R")) for w in WEEKS}
    out["rd_rows_week_fte"] = {w: round(v / 5, 1) for w, v in wk_rd.items()}
    overlap = sum(r["overlap"] for r in L)
    coll = sum(sum(r["alloc"].values()) for r in L if r["seat"] == "COLL-x2")
    out["build_overlap_days_months_0_3"] = overlap
    out["collector_prototype_days_brought_forward"] = coll
    out["rd_rows_net_of_overlap_fte"] = round((rd - overlap) / DAYS, 2)
    out["rd_rows_net_of_overlap_and_collectors_fte"] = round((rd - overlap - coll) / DAYS, 2)

    # 4. seat capacity check
    seat_heads = {}
    seat_week = defaultdict(lambda: defaultdict(float))
    seat_days = defaultdict(float)
    for r in L:
        seat_heads[r["seat"]] = max(seat_heads.get(r["seat"], 0), r["heads"])
        for w, d in r["alloc"].items():
            seat_week[r["seat"]][w] += d
            seat_days[r["seat"]] += d
    over = []
    for s, h in seat_heads.items():
        for w in WEEKS:
            if seat_week[s][w] > 5 * h + 1e-9:
                over.append((s, w, seat_week[s][w], 5 * h))
    out["seats_over_capacity"] = over
    out["named_people_or_heads"] = sum(seat_heads.values())
    out["seat_count"] = len(seat_heads)
    out["seat_table"] = {s: dict(heads=seat_heads[s], days=seat_days[s],
                                 peak_week_days=max(seat_week[s].values()))
                         for s in sorted(seat_heads)}
    out["rater_seats_heads"] = sum(h for s, h in seat_heads.items() if s.startswith("RATERS") or s == "CUR-P5" or s == "AUD-P1")

    # 5. non-people cost and all-in
    np_low = sum(v[0] for v in NONPEOPLE.values())
    np_high = sum(v[1] for v in NONPEOPLE.values())
    out["non_people_usd"] = [np_low, np_high]
    out["all_in_usd"] = [total * RATE_LOW + np_low, total * RATE_HIGH + np_high]
    out["share_of_2M_tranche"] = [round((total * RATE_LOW + np_low) / 2e6, 3),
                                  round((total * RATE_HIGH + np_high) / 2e6, 3)]
    counsel_days = f_days["X7"]
    out["counsel_days_in_protocols"] = counsel_days
    out["counsel_days_at_outside_rate_usd"] = [counsel_days * 8 * 500, counsel_days * 8 * 900]
    out["counsel_days_at_planning_rate_usd"] = [counsel_days * RATE_LOW, counsel_days * RATE_HIGH]
    cont = sum(CONTINGENT.values())
    out["contingent_person_days"] = cont
    out["contingent_usd"] = [cont * RATE_LOW, cont * RATE_HIGH]
    # phase reference: gap-04 staffs about 20.5 FTE in months 0 to 6
    out["gap04_months_0_3_fte_years"] = 20.5 * 0.25
    out["gap04_months_0_3_usd"] = [round(20.5 * 0.25 * 166000), round(20.5 * 0.25 * 215000)]
    out["gap04_months_0_6_usd"] = [round(20.5 * 0.5 * 166000), round(20.5 * 0.5 * 215000)]

    # 6. envelope options
    envelope_days = ENVELOPE_FTE * DAYS
    out["envelope_person_days"] = envelope_days
    out["ratio_to_envelope"] = round(total / envelope_days, 2)
    T = PROTOCOL_TOTALS
    staged_w1 = T["P1"] + T["P2"] + P3_PACKAGES["lab replay"] + T["P6"] + T["P7"] + T["P9"]
    staged_w2 = total - staged_w1
    out["staged_wave1_days"] = staged_w1
    out["staged_wave1_fte"] = round(staged_w1 / DAYS, 2)
    out["staged_wave2_days"] = staged_w2
    out["staged_wave2_fte"] = round(staged_w2 / DAYS, 2)
    # R&D-row days in wave 1: all R rows of P1, P2, P6, P7, plus P3 lab replay less its liaison share
    rd_p = defaultdict(float)
    for r in L:
        if r["func"].startswith("R"):
            rd_p[r["pilot"]] += sum(r["alloc"].values())
    out["rd_rows_by_pilot"] = dict(rd_p)
    p3_rd_share = rd_p["P3"] / T["P3"]
    w1_rd = rd_p["P1"] + rd_p["P2"] + rd_p["P6"] + rd_p["P7"] + rd_p["P9"] + P3_PACKAGES["lab replay"] * p3_rd_share
    out["staged_wave1_rd_rows_fte"] = round(w1_rd / DAYS, 2)
    out["staged_wave1_usd"] = [staged_w1 * RATE_LOW, staged_w1 * RATE_HIGH]
    # wave 1 non-people: P1, P2, P6, P7, P9 in full; from P3 only the CML licence
    # (5,000 to 15,000) and compute (1,500 to 3,500); the two devices serve the collector.
    w1_np_low = sum(NONPEOPLE[p][0] for p in ("P1", "P2", "P6", "P7", "P9")) + 5000 + 1500
    w1_np_high = sum(NONPEOPLE[p][1] for p in ("P1", "P2", "P6", "P7", "P9")) + 15000 + 3500
    out["staged_wave1_non_people_usd"] = [w1_np_low, w1_np_high]
    out["staged_wave1_all_in_usd"] = [staged_w1 * RATE_LOW + w1_np_low, staged_w1 * RATE_HIGH + w1_np_high]
    # non-people by category (same totals as NONPEOPLE)
    cat = {
        "lab licences and devices (P3)": (13000, 35000),
        "cloud and lab compute (P1, P2, P3, P4, P5, P8)": (9400, 21900),
        "model API (P1, P2)": (3100, 7100),
        "counsel and partner handling (P5, P6, P7)": (87000, 226000),
        "partner incentives in cash": (0, 0),
        "external reviewer premium, HSM month, advisers (P8, P9)": (0, 42400),
    }
    assert sum(v[0] for v in cat.values()) == np_low and sum(v[1] for v in cat.values()) == np_high
    out["non_people_by_category"] = cat
    # six-month need if all pilot R&D-row labour comes from gap-04's 20 FTE team
    six_low = 10 * 166000 + non_rd * RATE_LOW + np_low
    six_high = 10 * 215000 + non_rd * RATE_HIGH + np_high
    out["six_month_need_usd"] = [six_low, six_high]
    out["upper_case_all_in_usd"] = (total * RATE_HIGH + np_high + cont * RATE_HIGH + 2400
                                    + counsel_days * 8 * 900 - counsel_days * RATE_HIGH)
    out["rd_rows_share_of_gap04_team"] = round(rd / (20.5 * DAYS), 3)
    out["wave1_rd_share_of_gap04_team"] = round(w1_rd / (20.5 * DAYS), 3)
    out["weeks_1_5_avg_fte"] = round(sum(wk[w] for w in range(1, 6)) / 25, 1)
    out["weeks_6_10_avg_fte"] = round(sum(wk[w] for w in range(6, 11)) / 25, 1)
    out["weeks_11_12_avg_fte"] = round(sum(wk[w] for w in range(11, 13)) / 10, 1)
    minimum = T["P1"] + T["P6"] + T["P7"] + T["P9"]
    out["minimum_days"] = minimum
    out["minimum_fte"] = round(minimum / DAYS, 2)
    out["minimum_plus_P2_days"] = minimum + T["P2"]
    out["minimum_plus_P2_fte"] = round((minimum + T["P2"]) / DAYS, 2)

    # 7. cut order, cumulative days left in weeks 1 to 12
    cuts = [
        ("P5 to weeks 13 to 24 on partner estates", T["P5"]),
        ("P8 drills (D3) and injection gate (D4) to weeks 13 to 20", 55),
        ("P4 Windows spike to the first Patch Tuesday after week 12", 85),
        ("P3 partner package and ASA collector to weeks 13 to 20", 46),
        ("P3 first-platform collector to weeks 13 to 20", 49),
        ("P4 Linux spike as a build acceptance test after week 12", T["P4"] - 85),
        ("P8 design and prototype (D1, D2) charged to the build", T["P8"] - 55),
        ("P3 lab replay to weeks 13 to 24", 101),
        ("P2 to weeks 13 to 20", T["P2"]),
    ]
    left = total
    table = []
    for name, d in cuts:
        left -= d
        table.append((name, d, left, round(left / DAYS, 1)))
    out["cut_order"] = table
    assert left == minimum, (left, minimum)

    print(json.dumps(out, indent=1, default=str))


if __name__ == "__main__":
    main()
