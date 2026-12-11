#!/usr/bin/env python3
"""Analyze a SPFuzz++ -DTRACE log (logs/trace.txt): one line per target execution, syscall names separated by spaces.
Reports events per execution, distinct traces, and runs of identical consecutive lines (the AFL++ dry run executes each
seed several times in a row, so equal-run lengths show repeatability and distinct runs show input distinction)."""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import statistics


def analyze(lines, group):
    hashes, lengths, names = [], [], collections.Counter()
    empty = 0
    for line in lines:
        events = line.split()
        if not events:
            empty += 1
        lengths.append(len(events))
        names.update(events)
        hashes.append(hashlib.sha256(line.strip().encode()).hexdigest())
    runs = []
    for h in hashes:
        if runs and runs[-1][0] == h:
            runs[-1][1] += 1
        else:
            runs.append([h, 1])
    histogram = collections.Counter(length for _h, length in runs)
    nonempty_lengths = [n for n in lengths if n]
    return {
        'lines': len(lines), 'empty_lines': empty,
        'events_per_line': {'min': min(lengths), 'median': statistics.median(lengths), 'max': max(lengths)} if lengths else None,
        'events_per_nonempty_line_median': statistics.median(nonempty_lengths) if nonempty_lengths else None,
        'distinct_lines': len(set(hashes)), 'runs_of_identical_lines': len(runs),
        'run_length_histogram': dict(sorted(histogram.items())),
        'runs_of_expected_group_size': histogram.get(group, 0), 'expected_group_size': group,
        'distinct_runs': len(set(h for h, _n in runs)),
        'unique_syscall_names': len(names), 'top_syscalls': names.most_common(12),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('trace')
    parser.add_argument('--head', type=int, default=2000, help='analyze only the first N lines (dry run + early fuzzing)')
    parser.add_argument('--group', type=int, default=8, help='identical executions expected per seed')
    parser.add_argument('--output')
    args = parser.parse_args()
    lines = []
    total = 0
    with open(args.trace, 'r', errors='replace') as stream:
        for line in stream:
            total += 1
            if len(lines) < args.head:
                lines.append(line.rstrip('\n'))
    report = analyze(lines, args.group)
    report['total_lines_in_file'] = total
    report['file_bytes'] = Path(args.trace).stat().st_size
    if args.output:
        Path(args.output).write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({k: v for k, v in report.items() if k != 'top_syscalls'}))
    print('top:', report['top_syscalls'][:8])


if __name__ == '__main__':
    main()
