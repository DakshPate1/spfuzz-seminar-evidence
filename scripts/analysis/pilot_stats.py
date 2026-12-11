#!/usr/bin/env python3
"""Descriptive statistics and exploratory comparisons of per-run branch arcs by condition (host or guest, stdlib only).
Input JSON: {"seed_arcs": N, "arcs": {"base": [..], "A1": [..], ...}}. Each value is one independent 60 s campaign.
Reports per condition n/median/mean/sd/min/max/gain, and for each condition versus the reference: median difference with a
bootstrap percentile interval (fixed seed), Vargha-Delaney A12, and an EXACT two-sided Mann-Whitney p (all splits enumerated),
Holm-adjusted across comparisons. p-values are exploratory: small n, one target, one VM, proxy coverage."""
import itertools
import json
import random
import statistics
import sys


def midranks(values):
    order = sorted(range(len(values)), key=lambda i: values[i])
    ranks = [0.0] * len(values)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and values[order[j + 1]] == values[order[i]]:
            j += 1
        for k in range(i, j + 1):
            ranks[order[k]] = (i + j) / 2.0 + 1.0
        i = j + 1
    return ranks


def a12(x, y):
    """Probability that a random x exceeds a random y (ties count half)."""
    wins = sum((1.0 if a > b else 0.5 if a == b else 0.0) for a in x for b in y)
    return wins / (len(x) * len(y))


def exact_mwu_p(x, y):
    """Two-sided exact Mann-Whitney p: enumerate every assignment of the pooled midranks to a group of size len(x)."""
    pooled = list(x) + list(y)
    ranks = midranks(pooled)
    n = len(x)
    observed = sum(ranks[:n])
    mean = n * (len(pooled) + 1) / 2.0
    deviation = abs(observed - mean)
    total = extreme = 0
    for combo in itertools.combinations(range(len(pooled)), n):
        total += 1
        if abs(sum(ranks[i] for i in combo) - mean) >= deviation - 1e-9:
            extreme += 1
    return extreme / total


def bootstrap_median_diff(x, y, resamples=10000, seed=1):
    rng = random.Random(seed)
    diffs = sorted(statistics.median([rng.choice(x) for _ in x]) - statistics.median([rng.choice(y) for _ in y])
                   for _ in range(resamples))
    return diffs[int(0.025 * resamples)], diffs[int(0.975 * resamples) - 1]


def holm(pvalues):
    order = sorted(range(len(pvalues)), key=lambda i: pvalues[i])
    adjusted = [0.0] * len(pvalues)
    running = 0.0
    for rank, i in enumerate(order):
        running = max(running, min(1.0, (len(pvalues) - rank) * pvalues[i]))
        adjusted[i] = running
    return adjusted


def analyze(arcs, seed_arcs, reference):
    out = {'by_condition': {}, 'versus': {}}
    for cond, values in sorted(arcs.items()):
        out['by_condition'][cond] = {
            'n': len(values), 'median': statistics.median(values), 'mean': round(statistics.mean(values), 1),
            'sd': round(statistics.stdev(values), 1) if len(values) > 1 else None, 'min': min(values), 'max': max(values),
            'median_gain_over_seeds': statistics.median(values) - seed_arcs}
    names = [c for c in sorted(arcs) if c != reference]
    pvalues = [exact_mwu_p(arcs[c], arcs[reference]) for c in names]
    for cond, p, padj in zip(names, pvalues, holm(pvalues)):
        low, high = bootstrap_median_diff(arcs[cond], arcs[reference])
        out['versus'][cond] = {'median_diff_vs_' + reference: statistics.median(arcs[cond]) - statistics.median(arcs[reference]),
                               'bootstrap95': [low, high], 'A12': round(a12(arcs[cond], arcs[reference]), 3),
                               'mwu_exact_p': round(p, 4), 'holm_p': round(padj, 4)}
    return out


def main():
    data = json.load(open(sys.argv[1]))
    reference = sys.argv[2] if len(sys.argv) > 2 else 'base'
    print(json.dumps(analyze(data['arcs'], data['seed_arcs'], reference), indent=2))


if __name__ == '__main__':
    main()
