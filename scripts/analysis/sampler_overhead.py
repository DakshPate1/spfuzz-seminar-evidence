#!/usr/bin/env python3
"""Sampler-overhead check (run INSIDE the guest; Python 3.6), 2026-11-22.
P2/P4 runs load exec_sampler.so, P1 runs do not. Both start identically (same seeds, argv, -t, -m, 1 vCPU), so the
executions per second over the first 600 s of each run are comparable: exec/s = total_execs / relative_time at the last
plot_data row with relative_time <= LIMIT. P1 is computed the same way from its own plot_data (not from fuzzer_stats).
Descriptive only (n = 3 per cell, different sessions); a large drop for one fuzzer and not the other would indicate overhead.
usage: sampler_overhead.py RAW_DIR [--limit 600] [--output overhead.json]"""
import argparse
import json
from pathlib import Path
import statistics


def rate_at(plot_data, limit):
    header, best = None, None
    for line in Path(plot_data).read_text(errors='replace').splitlines():
        if line.startswith('#'):
            header = [h.strip() for h in line.lstrip('#').split(',')]
            continue
        if not header or not line.strip():
            continue
        fields = dict(zip(header, (f.strip() for f in line.split(','))))
        t = int(fields['relative_time'])
        if 0 < t <= limit:
            best = (t, int(fields['total_execs']))
    return best


def label(config):
    name = config['implementation']
    if config.get('variant') not in (None, 'original', 'qemu'):
        name += '/' + config['variant']
    return name


def analyze(raw, limit):
    runs = []
    for d in sorted(Path(raw).iterdir()):
        stage = d.name.split('-')[0]
        if stage not in ('p1', 'p2', 'p4') or not (d / 'manifest.json').exists():
            continue
        config = json.loads((d / 'manifest.json').read_text())['config']
        plots = sorted(d.glob('afl/*/plot_data'))
        point = rate_at(plots[0], limit) if plots else None
        runs.append({'id': d.name, 'stage': stage, 'sampler': 'sampler' in config, 'target': config['benchmark'],
                     'fuzzer': label(config), 'replicate': config['replicate'],
                     'time_s': point[0] if point else None, 'total_execs': point[1] if point else None,
                     'execs_per_s': round(point[1] / point[0], 1) if point else None})
    cells = {}
    for r in runs:
        if r['execs_per_s'] is None:
            continue
        key = '%s %s %s' % (r['target'], r['fuzzer'], 'sampler' if r['sampler'] else 'no-sampler')
        cells.setdefault(key, []).append(r['execs_per_s'])
    summary = {k: {'values': v, 'median': statistics.median(v)} for k, v in sorted(cells.items())}
    return {'limit_s': limit, 'runs': runs, 'cells': summary,
            'note': 'exec/s over the first LIMIT seconds from plot_data; P1 = no sampler, P2/P4 = exec_sampler loaded'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('raw')
    parser.add_argument('--limit', type=int, default=600)
    parser.add_argument('--output')
    args = parser.parse_args()
    report = analyze(args.raw, args.limit)
    if args.output:
        Path(args.output).write_text(json.dumps(report, indent=2) + '\n')
    for r in report['runs']:
        print('%-26s %-12s t %s ex %s rate %s' % (r['id'], r['fuzzer'], r['time_s'], r['total_execs'], r['execs_per_s']))
    for k, v in report['cells'].items():
        print('CELL %-40s med %s %s' % (k, v['median'], v['values']))


if __name__ == '__main__':
    main()
