#!/usr/bin/env python3
"""Independent branch-coverage replay (run INSIDE the guest, unprivileged).
Replays each retained AFL queue through a gcov-instrumented build of the same target source with a private counter
directory, runs gcov -b -c, and records the exact numerator (branch arcs taken at least once) and denominator (all branch arcs)
over the .c translation units that have a .gcno in the build tree. Headers are reported separately and excluded.
Queue replay is retained-corpus coverage: inputs AFL discarded are not counted. Bitmap/queue counts are NOT coverage."""
import argparse
import collections
import hashlib
import json
import os
from pathlib import Path
import resource
import shutil
import subprocess
import time


def sha256_file(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def parse_gcov(text):
    """gcov -b -c text -> (lines_total, lines_executed, [(line, branch_index, taken_bool)])."""
    lines_total = lines_exec = 0
    arcs = []
    current = 0
    for raw in text.splitlines():
        if raw.startswith('branch'):
            parts = raw.split()
            taken = len(parts) > 3 and parts[2] == 'taken' and parts[3].isdigit() and int(parts[3]) > 0
            arcs.append((current, int(parts[1]), taken))
            continue
        if raw.startswith(('call', 'function', 'unconditional')):
            continue
        head, sep, rest = raw.partition(':')
        if not sep:
            continue
        number = rest.split(':', 1)[0].strip()
        if not number.isdigit() or number == '0':
            continue
        current = int(number)
        count = head.strip()
        if count == '-':
            continue
        lines_total += 1
        digits = count.rstrip('*')
        if digits.isdigit() and int(digits) > 0:
            lines_exec += 1
    return lines_total, lines_exec, arcs


def limits():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_AS, (4 * 1024**3, 4 * 1024**3))


def run_inputs(binary, inputs, argv, gcda_root, timeout):
    env = {'PATH': '/usr/bin:/bin', 'HOME': str(gcda_root), 'LANG': 'C',
           'GCOV_PREFIX': str(gcda_root), 'GCOV_PREFIX_STRIP': '0'}
    codes = collections.Counter()
    timeouts = 0
    start = time.monotonic()
    for path in inputs:
        cmd = [str(binary)] + [a.replace('@@', str(path)) for a in argv]
        try:
            proc = subprocess.run(cmd, cwd=str(gcda_root), env=env, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL, timeout=timeout, preexec_fn=limits)
            codes[proc.returncode] += 1
        except subprocess.TimeoutExpired:
            timeouts += 1
    return {'inputs': len(inputs), 'timeouts': timeouts, 'return_codes': {str(k): v for k, v in sorted(codes.items())},
            'elapsed_s': round(time.monotonic() - start, 2)}


def measure(gcno_dir, gcda_root, work, gcov_bin):
    """Copy .gcno next to the written .gcda, run gcov per .c with a .gcno, return per-file results."""
    known = set(p.stem for p in Path(gcno_dir).glob('*.gcno'))
    matching = sorted(set(p.parent for p in Path(gcda_root).rglob('*.gcda') if p.stem in known))
    if len(matching) > 1:
        raise RuntimeError('counters for our objects written to more than one directory: ' + str([str(d) for d in matching]))
    data_dir = matching[0] if matching else Path(gcda_root) / 'no-counters-written'
    ignored = sorted(str(p.relative_to(gcda_root)) for p in Path(gcda_root).rglob('*.gcda') if p.parent != data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    work.mkdir(parents=True, exist_ok=True)
    stems = []
    for gcno in sorted(Path(gcno_dir).glob('*.gcno')):
        shutil.copy2(str(gcno), str(data_dir / gcno.name))
        source = Path(gcno_dir) / (gcno.stem + '.c')
        if source.exists():
            shutil.copy2(str(source), str(work / source.name))
            stems.append(gcno.stem)
    files, headers, arcs_taken = {}, {}, []
    log = []
    for stem in stems:
        proc = subprocess.run([gcov_bin, '-b', '-c', '-o', str(data_dir), stem + '.c'], cwd=str(work),
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300)
        log.append('== ' + stem + ' exit ' + str(proc.returncode) + '\n' + proc.stdout.decode('utf-8', 'replace')[-600:])
    for gcov_file in sorted(work.glob('*.gcov')):
        name = gcov_file.name[:-len('.gcov')]
        lines_total, lines_exec, arcs = parse_gcov(gcov_file.read_text(errors='replace'))
        row = {'lines_total': lines_total, 'lines_executed': lines_exec, 'branch_arcs_total': len(arcs),
               'branch_arcs_taken': sum(1 for a in arcs if a[2])}
        if name.endswith('.c') and name[:-2] in stems:
            files[name] = row
            arcs_taken.extend('%s:%d:%d' % (name, line, index) for line, index, taken in arcs if taken)
        else:
            headers[name] = row
    return files, headers, arcs_taken, log, ignored


def summarize(files):
    total = sum(r['branch_arcs_total'] for r in files.values())
    taken = sum(r['branch_arcs_taken'] for r in files.values())
    lines = sum(r['lines_total'] for r in files.values())
    executed = sum(r['lines_executed'] for r in files.values())
    return {'branch_arcs_total': total, 'branch_arcs_taken': taken,
            'branch_pct': round(100.0 * taken / total, 3) if total else None,
            'lines_total': lines, 'lines_executed': executed,
            'line_pct': round(100.0 * executed / lines, 3) if lines else None}


def equivalence(cov_binary, target, inputs, argv, timeout, scratch):
    """Do the instrumented and the fuzzing builds print the same stdout and exit code? (same gcda root is NOT used)"""
    scratch.mkdir(parents=True, exist_ok=False)
    env = {'PATH': '/usr/bin:/bin', 'HOME': str(scratch), 'LANG': 'C', 'GCOV_PREFIX': str(scratch), 'GCOV_PREFIX_STRIP': '0'}
    mismatches = []
    for path in inputs:
        outs = []
        for binary in (cov_binary, target):
            cmd = [str(binary)] + [a.replace('@@', str(path)) for a in argv]
            try:
                proc = subprocess.run(cmd, cwd=str(scratch), env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                      timeout=timeout, preexec_fn=limits)
                outs.append((proc.returncode, hashlib.sha256(proc.stdout).hexdigest()))
            except subprocess.TimeoutExpired:
                outs.append(('timeout', ''))
        if outs[0] != outs[1]:
            mismatches.append({'input': Path(path).name, 'coverage_build': outs[0], 'fuzz_target': outs[1]})
    return {'inputs': len(inputs), 'mismatches': len(mismatches), 'first_mismatches': mismatches[:5]}


def list_inputs(directory):
    return sorted(p for p in Path(directory).iterdir()
                  if p.is_file() and not p.is_symlink() and p.name != 'README.txt' and not p.name.startswith('.'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cov-binary', required=True)
    parser.add_argument('--gcno-dir', required=True, help='build tree with the .gcno files and the .c sources')
    parser.add_argument('--out', required=True)
    parser.add_argument('--run', action='append', default=[], help='LABEL=QUEUE_DIR (repeatable); label EMPTY= gives the zero baseline')
    parser.add_argument('--argv', nargs='*', default=['-a', '@@'])
    parser.add_argument('--timeout', type=int, default=10)
    parser.add_argument('--gcov', default='gcov')
    parser.add_argument('--compare-target')
    parser.add_argument('--compare-inputs')
    parser.add_argument('--compare-limit', type=int, default=125)
    args = parser.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=False)
    identity = {'utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'cov_binary_sha256': sha256_file(args.cov_binary),
                'gcno_sha256': {p.name: sha256_file(p) for p in sorted(Path(args.gcno_dir).glob('*.gcno'))},
                'gcov_version': (subprocess.run([args.gcov, '--version'], stdout=subprocess.PIPE).stdout.decode().splitlines() or ['unknown'])[0],
                'argv': args.argv, 'timeout_s': args.timeout,
                'policy': 'all .c translation units with a .gcno in gcno-dir; branch arc = one gcov -b -c branch line; taken = count > 0; '
                          'headers reported separately and excluded; retained-queue replay only'}
    report = {'identity': identity, 'runs': {}}
    if args.compare_target and args.compare_inputs:
        report['equivalence'] = equivalence(args.cov_binary, args.compare_target,
                                            list_inputs(args.compare_inputs)[:args.compare_limit], args.argv, args.timeout,
                                            out / '_equivalence-scratch')
    for spec in args.run:
        label, _sep, queue = spec.partition('=')
        inputs = list_inputs(queue) if queue else []
        run_dir = out / label
        gcda_root = run_dir / 'gcda'
        gcda_root.mkdir(parents=True)
        replay = run_inputs(args.cov_binary, inputs, args.argv, gcda_root, args.timeout)
        files, headers, arcs_taken, log, ignored = measure(args.gcno_dir, gcda_root, run_dir / 'gcov-work', args.gcov)
        (run_dir / 'gcov-log.txt').write_text('\n'.join(log))
        (run_dir / 'taken-arcs.txt').write_text('\n'.join(sorted(arcs_taken)) + '\n')
        listing = ''.join(p.name + ' ' + sha256_file(p) + '\n' for p in inputs)
        (run_dir / 'inputs.sha256').write_text(listing)
        report['runs'][label] = {'queue_dir': queue, 'replay': replay, 'totals': summarize(files),
                                 'per_file': files, 'headers_excluded': headers,
                                 'counters_of_objects_without_gcno_ignored': {'count': len(ignored), 'first': ignored[:5]},
                                 'input_listing_sha256': hashlib.sha256(listing.encode()).hexdigest()}
        t = report['runs'][label]['totals']
        print(label, replay['inputs'], 'inputs', t['branch_arcs_taken'], '/', t['branch_arcs_total'], 'branch arcs', t['branch_pct'], '%')
    (out / 'coverage.json').write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    main()
