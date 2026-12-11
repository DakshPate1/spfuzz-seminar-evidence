#!/usr/bin/env python3
"""Coverage table for benchmark runs (run INSIDE the guest; Python 3.6). Reads gcov_replay outputs whose run labels are
q-<run id> (retained queue), s-<run id> (executed-input sample written by exec_sampler) and optionally SEEDS, and the run
manifests in RAW_DIR. Per run: branch arcs taken by the queue, by the sample, and by their union (set union of the
taken-arcs.txt lines, so nothing is double counted), execs_done, arcs per 1000 executions, sample count and whether the
sampler hit its byte cap. Per target and fuzzer: medians, min, max (descriptive only, n = 3).
Fuzzer label: implementation, plus /<variant> for an ablation variant (e.g. SPFuzz++/A3) and /m<pow2> for AFL_MAP_SIZE.
Arcs are independent gcov branch arcs of the coverage build, never bitmap counts.
usage: cov_summary.py RAW_DIR COV_DIR [COV_DIR ...] [--output summary.json]"""
import argparse
import json
from pathlib import Path
import statistics


def fuzzer_label(config):
    label = config['implementation']
    if config.get('variant') not in (None, 'original', 'qemu'):
        label += '/' + config['variant']
    if config.get('map_size'):
        label += '/m%d' % (int(config['map_size']).bit_length() - 1)
    return label


def read_stats(path):
    result = {}
    for line in Path(path).read_text(errors='replace').splitlines():
        key, sep, value = line.partition(':')
        if sep:
            result[key.strip()] = value.strip()
    return result


def load_replays(cov_dirs):
    """label -> (totals, set of taken arcs, branch_arcs_total, coverage directory)"""
    replays = {}
    for cov in cov_dirs:
        report = json.loads((Path(cov) / 'coverage.json').read_text())
        for label, run in report['runs'].items():
            if label in replays:
                raise ValueError('label replayed twice: ' + label)
            arcs_file = Path(cov) / label / 'taken-arcs.txt'
            arcs = set(line for line in arcs_file.read_text().splitlines() if line) if arcs_file.exists() else set()
            if len(arcs) != run['totals']['branch_arcs_taken']:
                raise ValueError('taken-arcs.txt disagrees with totals for ' + label)
            replays[label] = (run['totals'], arcs, run['totals']['branch_arcs_total'], str(cov))
    return replays


def describe(values):
    values = [v for v in values if v is not None]
    if not values:
        return None
    return {'median': statistics.median(values), 'min': min(values), 'max': max(values), 'n': len(values)}


def analyze(raw, cov_dirs):
    replays = load_replays(cov_dirs)
    run_ids = sorted(set(label[2:] for label in replays if label[:2] in ('q-', 's-')))
    runs = []
    for run_id in run_ids:
        manifest = json.loads((Path(raw) / run_id / 'manifest.json').read_text())
        c = manifest['config']
        row = {'id': run_id, 'target': c['benchmark'], 'fuzzer': fuzzer_label(c), 'replicate': c['replicate'],
               'seconds': c['seconds'], 'termination': manifest.get('termination'), 'exit_code': manifest.get('exit_code')}
        stats_files = sorted((Path(raw) / run_id).glob('afl/*/fuzzer_stats'))
        if stats_files:
            s = read_stats(stats_files[0])
            row.update(execs_done=int(s.get('execs_done', 0)), corpus_count=int(s.get('corpus_count', 0)))
        q, smp = replays.get('q-' + run_id), replays.get('s-' + run_id)
        totals = set(r[2] for r in (q, smp) if r)
        if len(totals) > 1:
            raise ValueError('queue and sample replays use different denominators for ' + run_id)
        row['branch_arcs_total'] = totals.pop() if totals else None
        row['arcs_queue'] = q[0]['branch_arcs_taken'] if q else None
        row['arcs_sample'] = smp[0]['branch_arcs_taken'] if smp else None
        row['arcs_union'] = len((q[1] if q else set()) | (smp[1] if smp else set())) if (q or smp) else None
        samples = Path(raw) / run_id / 'samples'
        if samples.is_dir():
            names = [p.name for p in samples.iterdir()]
            row['samples'] = sum(1 for n in names if n.startswith('id-'))
            row['sampler_capped_at'] = sorted(n for n in names if n.startswith('.cap-'))[:1] or None
            row['sample_every'] = c.get('sampler', {}).get('every')
        execs = row.get('execs_done')
        for key in ('arcs_queue', 'arcs_sample', 'arcs_union'):
            if row.get(key) is not None and execs:
                row[key + '_per_1000_execs'] = round(1000.0 * row[key] / execs, 4)
        runs.append(row)
    by = {}
    for target in sorted(set(r['target'] for r in runs)):
        by[target] = {}
        for fuzzer in sorted(set(r['fuzzer'] for r in runs if r['target'] == target)):
            rows = [r for r in runs if r['target'] == target and r['fuzzer'] == fuzzer]
            by[target][fuzzer] = {key: describe([r.get(key) for r in rows])
                                  for key in ('arcs_queue', 'arcs_sample', 'arcs_union', 'execs_done', 'corpus_count',
                                              'arcs_queue_per_1000_execs', 'samples')}
    seeds = {label: replays[label][0]['branch_arcs_taken'] for label in replays if label.startswith('SEEDS')}
    return {'runs': runs, 'by_target': by, 'seed_baselines': seeds,
            'note': 'arcs = gcov branch arcs taken at least once in the coverage build (not bitmap counts); '
                    'union = set union of queue and sample arcs; sample = every Nth executed input (exec_sampler)'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('raw')
    parser.add_argument('cov', nargs='+')
    parser.add_argument('--output')
    args = parser.parse_args()
    report = analyze(args.raw, args.cov)
    if args.output:
        Path(args.output).write_text(json.dumps(report, indent=2) + '\n')
    for r in report['runs']:
        print('%-30s %-14s r%s q %s s %s u %s / %s ex %s n %s cap %s' % (
            r['id'][-30:], r['fuzzer'], r['replicate'], r['arcs_queue'], r['arcs_sample'], r['arcs_union'],
            r['branch_arcs_total'], r.get('execs_done'), r.get('samples'), r.get('sampler_capped_at')))
    for target, fuzzers in report['by_target'].items():
        for fuzzer, d in fuzzers.items():
            print('MED %s %s q %s s %s u %s' % (target, fuzzer, *[(d[k] or {}).get('median') for k in
                                                                  ('arcs_queue', 'arcs_sample', 'arcs_union')]))
    print('SEEDS', report['seed_baselines'])


if __name__ == '__main__':
    main()
