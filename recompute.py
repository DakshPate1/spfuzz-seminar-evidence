#!/usr/bin/env python3
"""Recompute the report's numbers from the per-run records in results/reports/data/.

Needs only Python 3.8+. Each line prints the recomputed value next to the value printed in the report;
any disagreement beyond rounding is marked MISMATCH and makes the script exit with status 1.
"""
import json
import sys
from pathlib import Path
from statistics import median

DATA = Path(__file__).resolve().parent / "results" / "reports" / "data"
ARMS = ("SPFuzz++", "AFL++QEMU")
TARGETS = ("readelf", "gzip", "cert-basic")
mismatches = 0


def load(name):
    return json.loads((DATA / name).read_text())


def check(label, value, reported, places):
    global mismatches
    ok = round(value, places) == round(reported, places)
    mismatches += not ok
    print(f"  {label:<60} {value:>12,.{places}f}   report: {reported:,.{places}f}" + ("" if ok else "   MISMATCH"))


def ranks(values):
    order = sorted(range(len(values)), key=values.__getitem__)
    result = [0.0] * len(values)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and values[order[j + 1]] == values[order[i]]:
            j += 1
        for k in range(i, j + 1):
            result[order[k]] = (i + j) / 2 + 1  # ties share their mean rank
        i = j + 1
    return result


def spearman(x, y):
    rx, ry = ranks(x), ranks(y)
    mx, my = sum(rx) / len(rx), sum(ry) / len(ry)
    cov = sum((a - mx) * (b - my) for a, b in zip(rx, ry))
    return cov / (sum((a - mx) ** 2 for a in rx) * sum((b - my) ** 2 for b in ry)) ** 0.5


# --- Speed (Table 2, Figure 4) ------------------------------------------------------------------
p1 = load("benchmark-repro-p1.json")
runs = p1["runs"]
REPORTED_SPEED = {  # target: (SPFuzz++ whole-run median, QEMU whole-run median, whole ratio, final-minute ratio)
    "readelf": (313, 770, 0.41, 0.43), "gzip": (182, 922, 0.20, 0.105), "cert-basic": (481, 951, 0.51, 0.60)}
print("Speed, ten-minute runs (executions per second)")
pairs_whole, pairs_last = [], []
for target in TARGETS:
    def rates(arm, field):
        rows = sorted((r for r in runs if r["target"] == target and r["fuzzer"] == arm), key=lambda r: r["replicate"])
        return [r[field] for r in rows]
    sp_w, qe_w = rates("SPFuzz++", "whole_run_execs_per_s"), rates("AFL++QEMU", "whole_run_execs_per_s")
    sp_l, qe_l = rates("SPFuzz++", "last60_execs_per_s"), rates("AFL++QEMU", "last60_execs_per_s")
    rep = REPORTED_SPEED[target]
    check(f"{target}: SPFuzz++ median, whole run", median(sp_w), rep[0], 0)
    check(f"{target}: QEMU median, whole run", median(qe_w), rep[1], 0)
    check(f"{target}: ratio of medians, whole run", median(sp_w) / median(qe_w), rep[2], 2 if rep[2] != 0.105 else 3)
    check(f"{target}: ratio of medians, final minute", median(sp_l) / median(qe_l), rep[3], 3 if rep[3] == 0.105 else 2)
    pairs_whole += [a / b for a, b in zip(sp_w, qe_w)]
    pairs_last += [a / b for a, b in zip(sp_l, qe_l)]
    paper = p1["by_target"][target]["paper_table2"]
    print(f"  {target}: paper Table 2 (as recorded) SPFuzz++ {paper['SPFuzz++']}, QEMU {paper['AFL++QEMU']}, ratio {paper['ratio']}")
check("pairs where QEMU was faster, whole run (of 9)", sum(r < 1 for r in pairs_whole), 9, 0)
check("smallest paired ratio, whole run", min(pairs_whole), 0.12, 2)
check("largest paired ratio, whole run", max(pairs_whole), 0.73, 2)
check("smallest paired ratio, final minute", min(pairs_last), 0.08, 2)
check("largest paired ratio, final minute", max(pairs_last), 3.00, 2)

# --- Equal map size (M1) ---------------------------------------------------------------------------
m1 = load("benchmark-repro-m1.json")
print("QEMU with the release's 2^18 map, readelf")
check("median executions per second", median(m1["attempt_2"]["runs"]["whole_run_execs_per_s"]), 780, 0)

# --- Coverage after thirty minutes (Table 2, Figure 5a-c) ----------------------------------------
p2 = load("benchmark-repro-p2.json")
REPORTED_ARCS = {"readelf": (1844, 2776), "gzip": (447, 725), "cert-basic": (1848, 1823)}
REPORTED_SEEDS = {"readelf": 1079, "gzip": 445, "cert-basic": 1719}
print("Coverage, thirty-minute runs (branch arcs reached by replaying the queue)")
for target in TARGETS:
    values = p2["targets"][target]["values_r1_r3"]
    check(f"{target}: SPFuzz++ median arcs", median(values["arcs_queue"]["SPFuzz++"]), REPORTED_ARCS[target][0], 0)
    check(f"{target}: QEMU median arcs", median(values["arcs_queue"]["AFL++QEMU"]), REPORTED_ARCS[target][1], 0)
    check(f"{target}: arcs from the seeds alone", p2["seed_arcs"][target], REPORTED_SEEDS[target], 0)
readelf = p2["targets"]["readelf"]["values_r1_r3"]
for arm, reported in (("SPFuzz++", 3.8), ("AFL++QEMU", 2.5)):
    # ratio of medians, as everywhere in the report (the median of per-run ratios would give 3.8 and 2.6)
    ratio = 1000 * median(readelf["arcs_queue"][arm]) / median(readelf["execs_done"][arm])
    check(f"readelf: {arm} arcs per 1000 executions", ratio, reported, 1)
check("readelf: QEMU / SPFuzz++ median executions", median(readelf["execs_done"]["AFL++QEMU"]) / median(readelf["execs_done"]["SPFuzz++"]), 2.26, 2)

# --- Blind comparison (Figure 5d) ------------------------------------------------------------------
p4 = load("benchmark-repro-p4.json")
arcs, execs = p4["primary_sample_arcs"], p4["execs_done"]
print("Release against its blind version, readelf (every 500th executed input)")
check("median sample arcs, with feedback", median(arcs["SPC"]), 1533, 0)
check("median sample arcs, blind", median(arcs["blind"]), 1541, 0)
check("pairs where the release led (of 3)", sum(a > b for a, b in zip(arcs["SPC"], arcs["blind"])), 1, 0)
check("blind / release median executions", median(execs["blind"]) / median(execs["SPC"]), 2.8, 1)

# --- One-minute feedback-switch experiment ----------------------------------------------------------
pilot = load("pilot-all-readelf.json")
x, y = [], []
for condition, values in pilot["arcs"].items():
    if condition == "A3":  # constant: the full-trace-only build never keeps an input
        continue
    x += pilot["execs"][condition]
    y += values
print(f"Feedback-switch experiment, readelf, 60 s ({len(x)} runs, A3 excluded as constant)")
check("number of runs", len(x), 40, 0)
check("Spearman rho, executions vs branch arcs", spearman(x, y), 0.91, 2)

check("A3 (full-trace only): runs keeping no new input (of 8)",
      sum(q == 125 for q in pilot["queue"]["A3"]), 8, 0)

print("\nAll values agree with the report." if not mismatches else f"\n{mismatches} MISMATCH(ES).")
sys.exit(1 if mismatches else 0)
