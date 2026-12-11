#!/usr/bin/env python3
"""Plot supplied measurements only. Run in a separate maintained analysis venv."""
import argparse
import csv
from pathlib import Path


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('csv', type=Path)
    p.add_argument('--metric', choices=['branch_fraction', 'execs_per_sec', 'active_byte_stability_pct', 'spc_patterns'], required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    if a.output.exists():
        raise ValueError('refusing to overwrite figure')
    with a.csv.open() as stream:
        rows = list(csv.DictReader(stream))
    if not rows:
        raise ValueError('no measurements')
    groups = {}
    for row in rows:
        if row['origin'] != 'measured':
            raise ValueError('only measured data may appear in our findings')
        if a.metric == 'branch_fraction':
            numerator, denominator = int(row['branches_covered']), int(row['branches_total'])
            if not 0 <= numerator <= denominator or denominator < 1:
                raise ValueError('invalid branch counts')
            value = numerator / denominator
        else:
            value = float(row[a.metric])
        groups.setdefault((row['benchmark'], row['variant'], row['replicate']), []).append((float(row['elapsed_s']), value))
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    fig, ax = plt.subplots(figsize=(9, 5))
    for (benchmark, variant, replicate), points in sorted(groups.items()):
        points.sort()
        ax.plot(*zip(*points), label=benchmark + '/' + variant + '/r' + replicate)
    labels = {'branch_fraction': 'Independent branches reached / total branches',
              'execs_per_sec': 'Executions / second', 'active_byte_stability_pct': 'Stable active bitmap bytes (%)',
              'spc_patterns': 'Distinct SPC patterns (requires exporter)'}
    ax.set(xlabel='Elapsed time (seconds)', ylabel=labels[a.metric],
           title='Our measurements; individual replicates')
    ax.legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(a.output)


if __name__ == '__main__':
    main()
