#!/usr/bin/env python3
"""Run INSIDE the guest. Table of pilot runs: fuzzer stats + independent coverage, then per-condition spread (min/median/max, n)."""
import json
from pathlib import Path
import statistics
import sys

root = Path(sys.argv[1])
coverage = json.loads((root / sys.argv[2]).read_text())['runs']
seed_arcs = coverage['SEEDS']['totals']['branch_arcs_taken']
rows = []
for d in sorted((root / 'results' / 'raw').glob('pilot[0-9]-*')):
    manifest = json.loads((d / 'manifest.json').read_text())
    stats = {}
    stats_file = next(d.glob('afl/*/fuzzer_stats'), None)
    if stats_file:
        for line in stats_file.read_text().splitlines():
            key, _sep, value = line.partition(':')
            stats[key.strip()] = value.strip()
    cond, rep = d.name.split('-')[1], int(d.name.rsplit('-r', 1)[1])
    totals = coverage.get(d.name, {}).get('totals', {})
    rows.append({'run': d.name, 'cond': cond, 'rep': rep, 'status': manifest.get('status'), 'termination': manifest.get('termination'),
                 'exit': manifest.get('exit_code'), 'execs': stats.get('execs_done'), 'queue': stats.get('corpus_count'),
                 'bitmap': stats.get('bitmap_cvg'), 'arcs': totals.get('branch_arcs_taken'), 'pct': totals.get('branch_pct'),
                 'flushed': manifest.get('final_stats_flushed', True)})
for r in sorted(rows, key=lambda r: (r['cond'], r['rep'])):
    print('ROW', r['cond'], r['rep'], r['arcs'], r['queue'], r['bitmap'], r['execs'], r['termination'], r['exit'])
summary = {}
for cond in sorted(set(r['cond'] for r in rows)):
    arcs = [r['arcs'] for r in rows if r['cond'] == cond and r['arcs'] is not None]
    if arcs:
        summary[cond] = {'n': len(arcs), 'arcs': arcs, 'min': min(arcs), 'median': statistics.median(arcs), 'max': max(arcs),
                         'mean': round(statistics.mean(arcs), 1), 'sd': round(statistics.stdev(arcs), 1) if len(arcs) > 1 else None,
                         'gain_over_seeds_median': statistics.median(arcs) - seed_arcs}
print('seed arcs', seed_arcs)
for cond, s in summary.items():
    print(cond, s)
(root / 'results' / 'pilot-all-summary.json').write_text(json.dumps({'rows': rows, 'by_condition': summary, 'seed_arcs': seed_arcs}, indent=2) + '\n')
