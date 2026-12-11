#!/usr/bin/env python3
"""P1 speed table (run INSIDE the guest; Python 3.6). For each run directory results/raw/<id> with a manifest.json:
overall exec/s (execs_done / run_time from fuzzer_stats) and steady-state exec/s over the last WINDOW seconds of plot_data
(difference of total_execs between the last row and the last row at or before t_end - WINDOW, divided by the time between them).
Per target: SPFuzz++ / AFL++QEMU ratio of the medians, with the min and max of the per-replicate ratios (replicate r of one
fuzzer paired with replicate r of the other). Descriptive only (n = 3).
usage: p1_speed.py RAW_DIR PREFIX [--window 60] [--output p1.json]"""
import argparse
import json
from pathlib import Path
import statistics


def read_stats(path):
    result = {}
    for line in Path(path).read_text(errors='replace').splitlines():
        key, sep, value = line.partition(':')
        if sep:
            result[key.strip()] = value.strip()
    return result


def read_plot(path):
    rows, header = [], None
    for line in Path(path).read_text(errors='replace').splitlines():
        if line.startswith('#'):
            header = [h.strip() for h in line.lstrip('# ').split(',')]
            continue
        if header and line.strip():
            values = [v.strip() for v in line.split(',')]
            rows.append(dict(zip(header, values)))
    return rows


def steady_rate(rows, window):
    points = [(float(r['relative_time']), float(r['total_execs'])) for r in rows if 'total_execs' in r and 'relative_time' in r]
    if len(points) < 2:
        return None, None
    t_end, e_end = points[-1]
    earlier = [p for p in points if p[0] <= t_end - window]
    if not earlier:
        return None, None
    t0, e0 = earlier[-1]
    return round((e_end - e0) / (t_end - t0), 2) if t_end > t0 else None, round(t_end - t0, 1)


def analyze(raw, prefix, window=60):
    runs = []
    for d in sorted(Path(raw).glob(prefix + '*')):
        manifest_path = d / 'manifest.json'
        if not manifest_path.exists():
            continue
        m = json.loads(manifest_path.read_text())
        c = m['config']
        stats_files = sorted(d.glob('afl/*/fuzzer_stats'))
        plot_files = sorted(d.glob('afl/*/plot_data'))
        row = {'id': d.name, 'target': c['benchmark'], 'fuzzer': c['implementation'], 'replicate': c['replicate'],
               'termination': m.get('termination'), 'exit_code': m.get('exit_code'), 'status': m.get('status')}
        if stats_files:
            s = read_stats(stats_files[0])
            execs, run_time = int(s.get('execs_done', 0)), float(s.get('run_time', 0) or 0)
            row.update(execs_done=execs, run_time_s=run_time, overall_execs_per_s=round(execs / run_time, 2) if run_time else None,
                       afl_execs_per_sec=float(s.get('execs_per_sec', 0)), corpus_count=int(s.get('corpus_count', 0)),
                       stability=s.get('stability'), bitmap_cvg=s.get('bitmap_cvg'), saved_hangs=int(s.get('saved_hangs', 0)),
                       slowest_exec_ms=s.get('slowest_exec_ms'), afl_version=s.get('afl_version'), target_mode=s.get('target_mode'))
        if plot_files:
            rate, span = steady_rate(read_plot(plot_files[0]), window)
            row.update(steady_execs_per_s=rate, steady_span_s=span)
        runs.append(row)
    summary = {}
    for target in sorted(set(r['target'] for r in runs)):
        def rates(fuzzer):
            return {r['replicate']: r.get('steady_execs_per_s') for r in runs
                    if r['target'] == target and r['fuzzer'] == fuzzer and r.get('steady_execs_per_s')}
        spc, qemu = rates('SPFuzz++'), rates('AFL++QEMU')
        entry = {'SPFuzz++': sorted(spc.values()), 'AFL++QEMU': sorted(qemu.values())}
        if spc and qemu:
            entry['median_SPFuzz++'] = statistics.median(spc.values())
            entry['median_AFL++QEMU'] = statistics.median(qemu.values())
            entry['ratio_of_medians'] = round(entry['median_SPFuzz++'] / entry['median_AFL++QEMU'], 3)
            paired = [spc[k] / qemu[k] for k in sorted(set(spc) & set(qemu))]
            if paired:
                entry['paired_ratio_min_max'] = [round(min(paired), 3), round(max(paired), 3)]
        summary[target] = entry
    return {'window_s': window, 'runs': runs, 'by_target': summary}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('raw')
    parser.add_argument('prefix')
    parser.add_argument('--window', type=int, default=60)
    parser.add_argument('--output')
    args = parser.parse_args()
    report = analyze(args.raw, args.prefix, args.window)
    if args.output:
        Path(args.output).write_text(json.dumps(report, indent=2) + '\n')
    for r in report['runs']:
        print('%-28s %-9s r%s %s exec %s run %ss all %s/s last%d %s/s q %s stab %s hang %s' % (
            r['id'][-28:], r['fuzzer'], r['replicate'], r.get('termination'), r.get('execs_done'), r.get('run_time_s'),
            r.get('overall_execs_per_s'), args.window, r.get('steady_execs_per_s'), r.get('corpus_count'), r.get('stability'),
            r.get('saved_hangs')))
    for target, e in report['by_target'].items():
        print('RATIO %s SPFuzz++ %s AFL++QEMU %s ratio %s paired %s' % (target, e['SPFuzz++'], e['AFL++QEMU'],
                                                                     e.get('ratio_of_medians'), e.get('paired_ratio_min_max')))


if __name__ == '__main__':
    main()
