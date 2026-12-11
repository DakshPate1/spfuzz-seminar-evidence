#!/usr/bin/env python3
"""Recompute local throughputs and coverage from the supplied per-run summaries."""
import json
from pathlib import Path
from statistics import median

data = Path(__file__).resolve().parent / "data"
speed = json.loads((data / "benchmark-repro-p1.json").read_text())["runs"]
coverage = json.loads((data / "benchmark-repro-p2.json").read_text())["targets"]
blind = json.loads((data / "benchmark-repro-p4.json").read_text())["primary_sample_arcs"]
equal_map = json.loads((data / "benchmark-repro-m1.json").read_text())
arms = ("SPFuzz++", "AFL++QEMU")

print("Target       Final-min. ratio   Whole-run ratio   Retained branch arcs")
for target, details in coverage.items():
    ratios = []
    for field in ("last60_execs_per_s", "whole_run_execs_per_s"):
        sp, qemu = (
            median(row[field] for row in speed if row["target"] == target and row["fuzzer"] == arm)
            for arm in arms
        )
        ratios.append(sp / qemu)
    sp, qemu = (median(details["values_r1_r3"]["arcs_queue"][arm]) for arm in arms)
    print(f"{target:<12} {ratios[0]:>16.3f} {ratios[1]:>17.3f} {sp:>12,} / {qemu:,}")

wins = sum(feedback > control for feedback, control in zip(blind["SPC"], blind["blind"]))
print(f"Blind comparison, median sample arcs: {median(blind['SPC']):,} / {median(blind['blind']):,}")
print(f"Pairs favouring feedback: {wins} / {len(blind['SPC'])}")
rates = equal_map["attempt_2"]["runs"]["whole_run_execs_per_s"]
print(f"Equal-map QEMU median throughput on readelf: {median(rates):.1f} exec/s")
