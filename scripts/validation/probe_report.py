#!/usr/bin/env python3
"""Analyze spc_probe bitmap dumps. Layout: ROOT/<variant>/seed-<name>.map and ROOT/<variant>/rep-<name>-<k>.map.
Proves that ablation switches remove exactly one feedback component: base == A1 + A3 (window-only + full-only) per seed,
and A0c == A1 + A3c. Also reports tuples per seed, distinct maps across seeds and repeatability."""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import statistics

MAP_SIZE = 1 << 18  # SPFuzz++ config.h MAP_SIZE_POW2 18; the released full-trace index is 0 or MAP_SIZE


def parse_map(text):
    result = {}
    for line in text.splitlines():
        if line.startswith('#'):
            continue
        key, sep, value = line.strip().partition(':')
        if sep and key.isdigit() and value.isdigit():
            result[int(key)] = int(value)
    return result


def add_maps(a, b):
    """Elementwise sum modulo 256 (the bitmap cells are unsigned bytes)."""
    out = dict(a)
    for key, value in b.items():
        out[key] = (out.get(key, 0) + value) % 256
    return {k: v for k, v in out.items() if v}


def digest(m):
    return hashlib.sha256(json.dumps(sorted(m.items())).encode()).hexdigest()


def load_variant(directory):
    seeds, reps = {}, collections.defaultdict(list)
    for path in sorted(Path(directory).glob('*.map')):
        name = path.name[:-4]
        parsed = parse_map(path.read_text())
        if name.startswith('seed-'):
            seeds[name[5:]] = parsed
        elif name.startswith('rep-'):
            reps[name[4:].rsplit('-', 1)[0]].append(parsed)
    return seeds, reps


def analyze(variants):
    """variants: {id: (seeds{name: map}, reps{name: [map,...]})}"""
    report = {'variants': {}, 'additivity': {}}
    for vid, (seeds, reps) in sorted(variants.items()):
        sizes = [len(m) for m in seeds.values()]
        in_full_index = [sum(1 for k in m if k in (0, MAP_SIZE)) for m in seeds.values()]
        report['variants'][vid] = {
            'seeds': len(seeds), 'empty_maps': sum(1 for m in seeds.values() if not m),
            'tuples_per_seed': {'min': min(sizes), 'median': statistics.median(sizes), 'max': max(sizes)} if sizes else None,
            'distinct_maps_among_seeds': len(set(digest(m) for m in seeds.values())),
            'seeds_touching_index_0_or_MAP_SIZE': sum(1 for n in in_full_index if n),
            'cells_beyond_map_end_seen': sum(1 for m in seeds.values() if any(k >= MAP_SIZE for k in m)),
            'repeat_seeds': len(reps),
            'repeat_seeds_identical': sum(1 for ms in reps.values() if len(set(digest(m) for m in ms)) == 1),
        }
    for whole, parts in (('base', ('A1', 'A3')), ('A0c', ('A1', 'A3c'))):
        if whole in variants and all(p in variants for p in parts):
            bad = []
            for name, m in variants[whole][0].items():
                pa, pb = variants[parts[0]][0].get(name), variants[parts[1]][0].get(name)
                if pa is None or pb is None or add_maps(pa, pb) != m:
                    bad.append(name)
            report['additivity']['%s == %s + %s' % (whole, parts[0], parts[1])] = {
                'seeds_checked': len(variants[whole][0]), 'seeds_violating': len(bad), 'first_violations': bad[:5]}
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root')
    parser.add_argument('--output')
    args = parser.parse_args()
    variants = {p.name: load_variant(p) for p in sorted(Path(args.root).iterdir()) if p.is_dir()}
    report = analyze(variants)
    if args.output:
        Path(args.output).write_text(json.dumps(report, indent=2) + '\n')
    for vid, row in report['variants'].items():
        print(vid, json.dumps(row))
    for key, row in report['additivity'].items():
        print(key, json.dumps(row))


if __name__ == '__main__':
    main()
