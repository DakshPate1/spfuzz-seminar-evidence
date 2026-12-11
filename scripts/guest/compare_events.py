#!/usr/bin/env python3
"""Run INSIDE the guest. Cross-check the probe against the tracing-build run: events per seed from the probe dump
('# events N') versus the length of the first trace line of each seed's group in trace.txt (7 identical dry-run lines per seed)."""
import sys
from pathlib import Path

probe_dir, trace, group = Path(sys.argv[1]), sys.argv[2], int(sys.argv[3])
seeds = sorted(p.name[5:-4] for p in probe_dir.glob('seed-*.map'))
probe = {}
for name in seeds:
    for line in (probe_dir / ('seed-%s.map' % name)).read_text().splitlines():
        if line.startswith('# events'):
            probe[name] = int(line.split()[2])
lines = []
with open(trace, errors='replace') as stream:
    for i, line in enumerate(stream):
        if i >= group * len(seeds):
            break
        lines.append(line)
fuzz = [len(lines[k * group].split()) for k in range(len(seeds))]
pairs = [(probe.get(n), f) for n, f in zip(seeds, fuzz)]
equal = sum(1 for a, b in pairs if a == b)
print('seeds', len(seeds), 'probe==trace', equal, 'different', len(seeds) - equal)
print('probe events min/median/max', min(probe.values()), sorted(probe.values())[len(probe) // 2], max(probe.values()))
print('trace events min/median/max', min(fuzz), sorted(fuzz)[len(fuzz) // 2], max(fuzz))
print('first diffs', [(n, a, b) for n, (a, b) in zip(seeds, pairs) if a != b][:6])
