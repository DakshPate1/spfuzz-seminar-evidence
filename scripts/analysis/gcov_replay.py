#!/usr/bin/env python3
"""Independent branch-coverage replay (run INSIDE the guest, unprivileged).
Replays each retained AFL queue through a gcov-instrumented build of the same target source with a private counter
directory, runs gcov -b -c, and records the exact numerator (branch arcs taken at least once) and denominator (all branch arcs)
over the .c translation units that have a .gcno in the build tree. Headers are reported separately and excluded.
Queue replay is retained-corpus coverage: inputs AFL discarded are not counted. Bitmap/queue counts are NOT coverage.
v2 (2026-11-21): --gcno-dir is repeatable (multi-directory builds such as gzip lib/ or libksba src/.libs); each directory is
matched to the counter directory whose path tail fits it best; v2.1 (2026-11-22) adds --argv-json; --gcov-format intermediate (gcov -i, no sources needed, one
gcov call per object); --env KEY=VALUE for the replay (e.g. LD_LIBRARY_PATH). One text-format directory behaves as v1."""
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


def parse_intermediate(text):
    """gcov -i (GCC 4.9-8 text intermediate format) -> {source_path: (lines_total, lines_executed, [(line, idx, taken)])}."""
    records, current, branch_index = {}, None, {}
    for raw in text.splitlines():
        key, _sep, value = raw.partition(':')
        if key == 'file':
            current = value.strip()
            records.setdefault(current, [{}, []])
            branch_index = {}
        elif current is None:
            continue
        elif key == 'lcount':
            fields = value.split(',')
            line, count = int(fields[0]), int(fields[1])
            counts = records[current][0]
            counts[line] = max(counts.get(line, 0), count)
        elif key == 'branch':
            line_text, _c, kind = value.partition(',')
            line = int(line_text)
            index = branch_index.get(line, 0)
            branch_index[line] = index + 1
            records[current][1].append((line, index, kind.strip() == 'taken'))
    return {name: (len(counts), sum(1 for c in counts.values() if c > 0), arcs)
            for name, (counts, arcs) in records.items()}


def limits():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_AS, (4 * 1024**3, 4 * 1024**3))


def run_inputs(binary, inputs, argv, gcda_root, timeout, extra_env=None):
    env = {'PATH': '/usr/bin:/bin', 'HOME': str(gcda_root), 'LANG': 'C',
           'GCOV_PREFIX': str(gcda_root), 'GCOV_PREFIX_STRIP': '0'}
    env.update(extra_env or {})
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


def parse_specs(values):
    """--gcno-dir DIR or DIR::SOURCE_DIR -> [{'dir','src','label','stems'}]; label '' for a single directory (v1 names)."""
    specs = []
    for value in values:
        directory, _sep, source = value.partition('::')
        specs.append({'dir': Path(directory).resolve(), 'src': Path(source).resolve() if source else None,
                      'stems': set(p.stem for p in Path(directory).glob('*.gcno'))})
    if len(specs) > 1:
        common = Path(os.path.commonpath([str(spec['dir']) for spec in specs]))
        for spec in specs:
            spec['label'] = str(spec['dir'].relative_to(common)) if spec['dir'] != common else '.'
    elif specs:
        specs[0]['label'] = ''
    labels = [spec['label'] for spec in specs]
    if len(set(labels)) != len(labels):
        raise RuntimeError('duplicate gcno directories: ' + str(labels))
    return specs


def tail_match(a, b):
    """Number of trailing path components shared by two paths."""
    n = 0
    for x, y in zip(reversed(Path(a).parts), reversed(Path(b).parts)):
        if x != y:
            break
        n += 1
    return n


def assign_counters(specs, gcda_root):
    """Map each gcno directory to the one counter directory written for its objects; everything else is ignored."""
    written = {}
    for p in Path(gcda_root).rglob('*.gcda'):
        written.setdefault(p.parent, set()).add(p.stem)
    owner, ignored = {}, []
    for directory in sorted(written):
        candidates = [(tail_match(directory, spec['dir']), i) for i, spec in enumerate(specs) if written[directory] & spec['stems']]
        if not candidates:
            ignored.extend(str((directory / (stem + '.gcda')).relative_to(gcda_root)) for stem in sorted(written[directory]))
            continue
        best = max(score for score, _i in candidates)
        top = [i for score, i in candidates if score == best]
        if len(top) > 1:
            raise RuntimeError('counter directory %s fits several gcno directories equally: %s'
                               % (directory, [specs[i]['label'] for i in top]))
        if top[0] in owner:
            raise RuntimeError('counters for our objects written to more than one directory: ' + str([str(owner[top[0]]), str(directory)]))
        owner[top[0]] = directory
    return owner, sorted(ignored)


def find_source(stem, spec):
    for base in (spec['dir'], spec['src']):
        if base is not None and (base / (stem + '.c')).exists():
            return base / (stem + '.c')
    return None


def measure(specs, gcda_root, work, gcov_bin, fmt='text'):
    """Copy .gcno next to the written .gcda, run gcov, return per-file results (names prefixed by the directory label)."""
    owner, ignored = assign_counters(specs, gcda_root)
    files, headers, arcs_taken, log, other_c = {}, {}, [], [], {}
    for i, spec in enumerate(specs):
        prefix = spec['label'] + '/' if spec['label'] else ''
        data_dir = owner.get(i, Path(gcda_root) / 'no-counters-written' / str(i))
        data_dir.mkdir(parents=True, exist_ok=True)
        wdir = Path(work) / spec['label'] if spec['label'] else Path(work)
        wdir.mkdir(parents=True, exist_ok=True)
        stems = []
        for gcno in sorted(spec['dir'].glob('*.gcno')):
            shutil.copy2(str(gcno), str(data_dir / gcno.name))
            source = find_source(gcno.stem, spec)
            if fmt == 'intermediate':
                stems.append(gcno.stem)
            elif source is not None:
                shutil.copy2(str(source), str(wdir / source.name))
                stems.append(gcno.stem)
        for stem in stems:
            cwd = wdir / ('obj-' + stem) if fmt == 'intermediate' else wdir
            cwd.mkdir(exist_ok=True)
            flags = ['-i', '-b'] if fmt == 'intermediate' else ['-b', '-c']
            proc = subprocess.run([gcov_bin] + flags + ['-o', str(data_dir), stem + '.c'], cwd=str(cwd),
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300)
            log.append('== ' + prefix + stem + ' exit ' + str(proc.returncode) + '\n' + proc.stdout.decode('utf-8', 'replace')[-600:])
            if fmt != 'intermediate':
                continue
            records = {}
            for out in sorted(cwd.glob('*.gcov')):
                records.update(parse_intermediate(out.read_text(errors='replace')))
            c_records = [name for name in records if name.endswith('.c')]
            primary = [name for name in c_records if Path(name).name == stem + '.c']
            if not primary and len(c_records) == 1:
                primary = c_records
            for name, (lines_total, lines_exec, arcs) in records.items():
                row = {'lines_total': lines_total, 'lines_executed': lines_exec, 'branch_arcs_total': len(arcs),
                       'branch_arcs_taken': sum(1 for a in arcs if a[2])}
                if name in primary[:1]:
                    key = prefix + Path(name).name
                    if key in files:
                        raise RuntimeError('two objects claim the same source file: ' + key)
                    files[key] = row
                    arcs_taken.extend('%s:%d:%d' % (key, line, index) for line, index, taken in arcs if taken)
                elif name.endswith('.c'):
                    other_c[prefix + stem + ' -> ' + name] = row
                else:
                    headers[prefix + Path(name).name] = row
        if fmt == 'intermediate':
            continue
        for gcov_file in sorted(wdir.glob('*.gcov')):
            name = gcov_file.name[:-len('.gcov')]
            lines_total, lines_exec, arcs = parse_gcov(gcov_file.read_text(errors='replace'))
            row = {'lines_total': lines_total, 'lines_executed': lines_exec, 'branch_arcs_total': len(arcs),
                   'branch_arcs_taken': sum(1 for a in arcs if a[2])}
            if name.endswith('.c') and name[:-2] in stems:
                files[prefix + name] = row
                arcs_taken.extend('%s:%d:%d' % (prefix + name, line, index) for line, index, taken in arcs if taken)
            else:
                headers[prefix + name] = row
    counters = {spec['label'] or '.': (str(owner[i].relative_to(gcda_root)) if i in owner else None) for i, spec in enumerate(specs)}
    return files, headers, arcs_taken, log, ignored, {'counter_dirs': counters, 'other_c_records_excluded': other_c}


def summarize(files):
    total = sum(r['branch_arcs_total'] for r in files.values())
    taken = sum(r['branch_arcs_taken'] for r in files.values())
    lines = sum(r['lines_total'] for r in files.values())
    executed = sum(r['lines_executed'] for r in files.values())
    return {'branch_arcs_total': total, 'branch_arcs_taken': taken,
            'branch_pct': round(100.0 * taken / total, 3) if total else None,
            'lines_total': lines, 'lines_executed': executed,
            'line_pct': round(100.0 * executed / lines, 3) if lines else None}


def equivalence(cov_binary, target, inputs, argv, timeout, scratch, extra_env=None):
    """Do the instrumented and the fuzzing builds print the same stdout and exit code? (same gcda root is NOT used)"""
    scratch.mkdir(parents=True, exist_ok=False)
    env = {'PATH': '/usr/bin:/bin', 'HOME': str(scratch), 'LANG': 'C', 'GCOV_PREFIX': str(scratch), 'GCOV_PREFIX_STRIP': '0'}
    env.update(extra_env or {})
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
    parser.add_argument('--gcno-dir', required=True, action='append',
                        help='directory with .gcno files (and the .c sources for text format); DIR::SOURCE_DIR names a separate '
                             'source directory; repeatable for multi-directory builds')
    parser.add_argument('--gcov-format', choices=['text', 'intermediate'], default='text',
                        help='text = gcov -b -c on .c files found beside the objects (v1); intermediate = gcov -i, every object')
    parser.add_argument('--env', action='append', default=[], help='KEY=VALUE added to the replay environment (repeatable)')
    parser.add_argument('--out', required=True)
    parser.add_argument('--run', action='append', default=[], help='LABEL=QUEUE_DIR (repeatable); label EMPTY= gives the zero baseline')
    parser.add_argument('--argv', nargs='*', default=['-a', '@@'])
    parser.add_argument('--argv-json', help='target argv as a JSON list (v2.1: arguments starting with - cannot go through --argv)')
    parser.add_argument('--timeout', type=int, default=10)
    parser.add_argument('--gcov', default='gcov')
    parser.add_argument('--compare-target')
    parser.add_argument('--compare-inputs')
    parser.add_argument('--compare-limit', type=int, default=125)
    args = parser.parse_args()
    if args.argv_json:
        args.argv = json.loads(args.argv_json)
        if not isinstance(args.argv, list) or args.argv.count('@@') != 1:
            parser.error('--argv-json must be a JSON list with exactly one @@')
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=False)
    specs = parse_specs(args.gcno_dir)
    extra_env = dict(item.split('=', 1) for item in args.env)
    try:
        ldd = subprocess.run(['ldd', args.cov_binary], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             env=dict({'PATH': '/usr/bin:/bin'}, **extra_env), timeout=30).stdout.decode('utf-8', 'replace')
    except (OSError, subprocess.SubprocessError) as error:
        ldd = 'ldd failed: ' + str(error)
    identity = {'utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'cov_binary_sha256': sha256_file(args.cov_binary),
                'gcno_dirs': {spec['label'] or '.': {'dir': str(spec['dir']), 'source_dir': str(spec['src']) if spec['src'] else None}
                              for spec in specs},
                'gcno_sha256': {(spec['label'] + '/' if spec['label'] else '') + p.name: sha256_file(p)
                                for spec in specs for p in sorted(spec['dir'].glob('*.gcno'))},
                'gcov_format': args.gcov_format, 'replay_env_added': extra_env, 'cov_binary_ldd': ldd,
                'gcov_version': (subprocess.run([args.gcov, '--version'], stdout=subprocess.PIPE).stdout.decode().splitlines() or ['unknown'])[0],
                'argv': args.argv, 'timeout_s': args.timeout,
                'policy': ('text: all .c translation units with a .gcno and a .c beside it (or in its source dir); '
                           if args.gcov_format == 'text' else
                           'intermediate: every .gcno, its own .c record (gcov -i); ') +
                          'branch arc = one gcov branch record; taken = count > 0; headers reported separately and excluded; '
                          'replay of the given input directories only'}
    report = {'identity': identity, 'runs': {}}
    if args.compare_target and args.compare_inputs:
        report['equivalence'] = equivalence(args.cov_binary, args.compare_target,
                                            list_inputs(args.compare_inputs)[:args.compare_limit], args.argv, args.timeout,
                                            out / '_equivalence-scratch', extra_env)
    for spec in args.run:
        label, _sep, queue = spec.partition('=')
        inputs = list_inputs(queue) if queue else []
        run_dir = out / label
        gcda_root = run_dir / 'gcda'
        gcda_root.mkdir(parents=True)
        replay = run_inputs(args.cov_binary, inputs, args.argv, gcda_root, args.timeout, extra_env)
        files, headers, arcs_taken, log, ignored, mapping = measure(specs, gcda_root, run_dir / 'gcov-work', args.gcov,
                                                                    args.gcov_format)
        (run_dir / 'gcov-log.txt').write_text('\n'.join(log))
        (run_dir / 'taken-arcs.txt').write_text('\n'.join(sorted(arcs_taken)) + '\n')
        listing = ''.join(p.name + ' ' + sha256_file(p) + '\n' for p in inputs)
        (run_dir / 'inputs.sha256').write_text(listing)
        report['runs'][label] = {'queue_dir': queue, 'replay': replay, 'totals': summarize(files),
                                 'per_file': files, 'headers_excluded': headers,
                                 'counters_of_objects_without_gcno_ignored': {'count': len(ignored), 'first': ignored[:5]},
                                 'counter_mapping': mapping,
                                 'input_listing_sha256': hashlib.sha256(listing.encode()).hexdigest()}
        t = report['runs'][label]['totals']
        print(label, replay['inputs'], 'inputs', t['branch_arcs_taken'], '/', t['branch_arcs_total'], 'branch arcs', t['branch_pct'], '%')
    (out / 'coverage.json').write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    main()
