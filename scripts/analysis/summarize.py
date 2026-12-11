#!/usr/bin/env python3
"""Summarize observed fuzzer statistics; never interprets SPC as branch coverage."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import statistics


def summarize(run):
    manifest = json.loads((run / 'manifest.json').read_text())
    samples = [json.loads(line) for line in (run / 'metrics.jsonl').read_text().splitlines() if line.strip()]
    if not samples:
        raise ValueError('no measured samples in ' + str(run))
    last = samples[-1]
    s = last['stats']
    protocol = {k: v for k, v in manifest['config'].items() if k not in ('id', 'replicate', 'output', 'random_seed')}
    protocol_id = hashlib.sha256(json.dumps(protocol, sort_keys=True).encode()).hexdigest()
    return {'id': manifest['config']['id'], 'benchmark': manifest['config']['benchmark'],
            'variant': manifest['config']['variant'], 'replicate': manifest['config']['replicate'],
            'protocol_sha256': protocol_id,
            'elapsed_s': last['elapsed_s'], 'execs_done': int(s['execs_done']),
            'reported_execs_per_sec': float(s['execs_per_sec']),
            'corpus_entries': int(s.get('corpus_count', s.get('paths_total', 0))),
            'afl_stability': s.get('stability'), 'run_status': manifest['status']}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('runs', nargs='+', type=Path)
    p.add_argument('--output', type=Path, required=True)
    args = p.parse_args()
    rows = [summarize(run) for run in args.runs]
    with args.output.open('x', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    groups = {}
    for row in rows:
        if row['run_status'] != 'BLOCKED':
            groups.setdefault((row['benchmark'], row['variant'], row['protocol_sha256']), []).append(row['reported_execs_per_sec'])
    for group, values in groups.items():
        print(group, {'n': len(values), 'mean_exec_s': statistics.mean(values),
                      'median_exec_s': statistics.median(values),
                      'sample_sd_exec_s': statistics.stdev(values) if len(values) > 1 else None})


if __name__ == '__main__':
    main()
