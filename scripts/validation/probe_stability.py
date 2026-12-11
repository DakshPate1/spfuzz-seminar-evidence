#!/usr/bin/env python3
"""Stability of the SPC bitmap per seed from repeated spc_probe dumps (run INSIDE the guest; Python 3.6).
Input directory holds rep-<seed>-<k>.map files written by spc_probe (lines 'index:count', then '# status ...' and
'# events N total_length L'). For every seed: are all repeats identical (map AND event count)? Also reported, so a mostly-empty
bitmap cannot inflate the figure: entries that keep the same count in every repeat over the union of active entries
(active-entry stability), and the whole-map byte stability over MAP_SIZE + 4096 bytes (the probe's buffer).
usage: probe_stability.py DIR [--map-bytes N] [--output report.json]"""
import argparse
import collections
import json
from pathlib import Path
import re

NAME = re.compile(r'^rep-(?P<seed>.+)-(?P<k>\d+)\.map$')


def parse_map(text):
    entries, events, status = {}, None, None
    for line in text.splitlines():
        if line.startswith('# events'):
            events = int(line.split()[2])
        elif line.startswith('# status'):
            status = int(line.split()[2])
        elif line and not line.startswith('#'):
            index, count = line.split(':')
            entries[int(index)] = int(count)
    return entries, events, status


def analyze(directory, map_bytes=(1 << 18) + 4096):
    reps = collections.defaultdict(dict)
    for path in Path(directory).iterdir():
        match = NAME.match(path.name)
        if match:
            reps[match.group('seed')][int(match.group('k'))] = parse_map(path.read_text())
    seeds = {}
    for seed, runs in sorted(reps.items()):
        maps = [runs[k][0] for k in sorted(runs)]
        events = [runs[k][1] for k in sorted(runs)]
        union = set().union(*maps)
        steady = [i for i in union if len(set(m.get(i, 0) for m in maps)) == 1]
        seeds[seed] = {'repeats': len(maps), 'identical': all(m == maps[0] for m in maps) and len(set(events)) == 1,
                       'distinct_maps': len(set(tuple(sorted(m.items())) for m in maps)),
                       'active_union': len(union), 'active_steady': len(steady),
                       'events': sorted(set(e for e in events if e is not None)),
                       'nonzero_status': sorted(set(runs[k][2] for k in runs if runs[k][2]))}
    n = len(seeds)
    union_total = sum(s['active_union'] for s in seeds.values())
    steady_total = sum(s['active_steady'] for s in seeds.values())
    changed_bytes = sum(s['active_union'] - s['active_steady'] for s in seeds.values())
    first_maps = {}
    for seed, runs in reps.items():
        first_maps[seed] = tuple(sorted(runs[min(runs)][0].items()))
    return {'seeds': n, 'repeats_per_seed': sorted(set(s['repeats'] for s in seeds.values())),
            'seeds_identical': sum(1 for s in seeds.values() if s['identical']),
            'seed_stability_pct': round(100.0 * sum(1 for s in seeds.values() if s['identical']) / n, 2) if n else None,
            'active_entry_stability_pct': round(100.0 * steady_total / union_total, 3) if union_total else None,
            'whole_map_byte_stability_pct': round(100.0 * (1 - changed_bytes / float(n * map_bytes)), 5) if n else None,
            'empty_map_seeds': sum(1 for s in seeds.values() if s['active_union'] == 0),
            'distinct_maps_across_seeds': len(set(first_maps.values())),
            'unstable_seeds': [k for k, s in seeds.items() if not s['identical']][:20],
            'per_seed': seeds}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory')
    parser.add_argument('--map-bytes', type=int, default=(1 << 18) + 4096)
    parser.add_argument('--output')
    args = parser.parse_args()
    report = analyze(args.directory, args.map_bytes)
    if args.output:
        Path(args.output).write_text(json.dumps(report, indent=2) + '\n')
    print(' '.join('%s=%s' % (k, report[k]) for k in ('seeds', 'repeats_per_seed', 'seeds_identical', 'seed_stability_pct',
                                                      'active_entry_stability_pct', 'whole_map_byte_stability_pct',
                                                      'empty_map_seeds', 'distinct_maps_across_seeds')))
    if report['unstable_seeds']:
        print('unstable:', ' '.join(report['unstable_seeds'])[:300])


if __name__ == '__main__':
    main()
