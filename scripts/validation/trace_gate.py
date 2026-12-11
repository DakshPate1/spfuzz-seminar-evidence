#!/usr/bin/env python3
"""Trace-validation gate using afl-showmap (run INSIDE the guest, unprivileged, NoDrop already loaded).
Checks per input: nonempty feedback map, distinct maps for distinct inputs, identical maps for repeated identical inputs,
and an empty map for a control target that NoDrop does not trace. Writes gate.json plus every raw map.
This validates that feedback exists and behaves; it does not show the feedback is useful."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import statistics
import subprocess
import time


def parse_map(text):
    """afl-showmap output lines 'index:count' -> {index: count}."""
    result = {}
    for line in text.splitlines():
        key, sep, value = line.strip().partition(':')
        if sep and key.isdigit() and value.isdigit():
            result[int(key)] = int(value)
    return result


def run_batch(showmap, target, argv, in_dir, out_dir, timeout_ms, cwd):
    """afl-showmap batch mode: every file in in_dir runs through one forkserver; one map per input in out_dir."""
    Path(out_dir).mkdir(parents=True, exist_ok=False)
    cmd = [str(showmap), '-q', '-t', str(timeout_ms), '-m', 'none', '-i', str(in_dir), '-o', str(out_dir),
           '--', str(target)] + argv
    env = {'PATH': '/usr/bin:/bin', 'HOME': str(cwd), 'LANG': 'C', 'AFL_SKIP_BIN_CHECK': '1'}
    start = time.monotonic()
    proc = subprocess.run(cmd, cwd=str(cwd), env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=900)
    maps = {}
    for path in sorted(Path(out_dir).iterdir()):
        text = path.read_text()
        maps[path.name] = {'map': parse_map(text), 'map_sha256': hashlib.sha256(text.encode()).hexdigest()}
    return {'returncode': proc.returncode, 'elapsed_s': round(time.monotonic() - start, 3), 'maps': maps,
            'log_tail': proc.stdout[-300:].decode('utf-8', 'replace')}


def nonempty(m):
    """Feedback beyond the placeholder tuple 0 that afl_sys_setup always sets."""
    return any(index != 0 for index in m)


def summarize(seed_batch, stability_batches, control_batch, seeds_total, stability_names, control_total):
    maps = seed_batch['maps']
    counts = [len([k for k in v['map'] if k != 0]) for v in maps.values()]
    per_seed = {}
    for batch in stability_batches:
        for name, v in batch['maps'].items():
            per_seed.setdefault(name, []).append(v['map_sha256'])
    identical = sum(1 for name in stability_names
                    if len(per_seed.get(name, [])) == len(stability_batches) and len(set(per_seed[name])) == 1)
    return {
        'seeds_total': seeds_total, 'seeds_with_map': len(maps), 'seed_batch_exit': seed_batch['returncode'],
        'seeds_nonempty_feedback': sum(1 for v in maps.values() if nonempty(v['map'])),
        'distinct_maps_among_seeds': len(set(v['map_sha256'] for v in maps.values())),
        'tuples_per_seed_excluding_0': {'min': min(counts), 'median': statistics.median(counts), 'max': max(counts)} if counts else None,
        'stability_seeds': len(stability_names), 'stability_repeats': len(stability_batches),
        'stability_seeds_identical_maps': identical,
        'stability_distinct_hashes_per_seed': {n: len(set(per_seed.get(n, []))) for n in stability_names},
        'stability_batch_exits': [b['returncode'] for b in stability_batches],
        'control_total': control_total, 'control_with_map': len(control_batch['maps']),
        'control_nonempty_feedback': sum(1 for v in control_batch['maps'].values() if nonempty(v['map'])),
        'control_batch_exit': control_batch['returncode'],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--showmap', required=True)
    parser.add_argument('--target', required=True)
    parser.add_argument('--control-target', required=True)
    parser.add_argument('--seeds', required=True)
    parser.add_argument('--out', required=True)
    parser.add_argument('--argv', nargs='*', default=['-a', '@@'])
    parser.add_argument('--timeout-ms', type=int, default=1000)
    parser.add_argument('--stability-seeds', type=int, default=10)
    parser.add_argument('--repeats', type=int, default=8)
    parser.add_argument('--control-seeds', type=int, default=3)
    args = parser.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=False)
    (out / 'logs').mkdir()  # the forkserver logs to ./logs relative to its working directory
    seeds = sorted(p for p in Path(args.seeds).iterdir() if p.is_file() and not p.is_symlink() and p.stat().st_size)
    if not seeds:
        raise SystemExit('no seeds')
    for label, count in (('stab-seeds', args.stability_seeds), ('ctrl-seeds', args.control_seeds)):
        (out / label).mkdir()
        for seed in seeds[:count]:
            (out / label / seed.name).write_bytes(seed.read_bytes())
    seed_batch = run_batch(args.showmap, args.target, args.argv, args.seeds, out / 'maps-seeds', args.timeout_ms, out)
    stability_batches = [run_batch(args.showmap, args.target, args.argv, out / 'stab-seeds', out / ('maps-stab-%02d' % i),
                                   args.timeout_ms, out) for i in range(args.repeats)]
    control_batch = run_batch(args.showmap, args.control_target, args.argv, out / 'ctrl-seeds', out / 'maps-ctrl',
                              args.timeout_ms, out)
    summary = summarize(seed_batch, stability_batches, control_batch, len(seeds),
                        [p.name for p in seeds[:args.stability_seeds]], min(args.control_seeds, len(seeds)))
    strip = lambda b: {k: v for k, v in b.items() if k != 'maps'}
    report = {'utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'args': vars(args), 'summary': summary,
              'seed_batch': strip(seed_batch), 'stability_batches': [strip(b) for b in stability_batches],
              'control_batch': strip(control_batch), 'kernel': os.uname().release,
              'seed_map_sha256': {k: v['map_sha256'] for k, v in seed_batch['maps'].items()}}
    (out / 'gate.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(summary, indent=1))


if __name__ == '__main__':
    main()
