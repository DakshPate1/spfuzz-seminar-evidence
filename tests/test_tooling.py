import copy
import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, str(ROOT / path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


runner = load('runner', 'scripts/experiments/run.py')
spc = load('spc', 'scripts/validation/spc_oracle.py')
analysis = load('analysis', 'scripts/analysis/summarize.py')
acquisition = load('acquisition', 'scripts/setup/acquire.py')
gate = load('gate', 'scripts/validation/trace_gate.py')
tracelines = load('tracelines', 'scripts/validation/trace_lines.py')
gcovreplay = load('gcovreplay', 'scripts/analysis/gcov_replay.py')
probereport = load('probereport', 'scripts/validation/probe_report.py')
pilotstats = load('pilotstats', 'scripts/analysis/pilot_stats.py')
probestab = load('probestab', 'scripts/validation/probe_stability.py')
p1speed = load('p1speed', 'scripts/analysis/p1_speed.py')
covsummary = load('covsummary', 'scripts/analysis/cov_summary.py')
overhead = load('overhead', 'scripts/analysis/sampler_overhead.py')


class ToolingTests(unittest.TestCase):
    def test_union_and_windows(self):
        events = [{'name': x, 'parameters': {}} for x in 'abcde']
        sets = [spc.patterns(events, 2, w, 'none') for w in ('theta', '2theta', 'full')]
        self.assertEqual([len(s) for s in sets], [4, 2, 1])
        self.assertEqual(spc.patterns(events, 2, 'combined', 'none'), set.union(*sets))
        self.assertEqual(spc.patterns([], 2, 'combined', 'none'), set())
        self.assertEqual(len(spc.patterns(events[:1], 2, 'full', 'none')), 1)

    def test_parameters_instability_and_distinction(self):
        a = [{'name': 'open', 'parameters': {'path': 'a', 'pid': 1}}]
        b = [{'name': 'open', 'parameters': {'path': 'a', 'pid': 2}}]
        c = [{'name': 'open', 'parameters': {'path': 'b', 'pid': 1}}]
        def f(events, policy):
            return spc.patterns(events, 2, 'full', policy, {'open': ['path']})
        self.assertEqual(f(a, 'none'), f(c, 'none'))
        self.assertNotEqual(f(a, 'all'), f(b, 'all'))
        self.assertEqual(f(a, 'auto'), f(b, 'auto'))
        self.assertNotEqual(f(a, 'auto'), f(c, 'auto'))
        with self.assertRaises(ValueError):
            spc.patterns(a, 2)

    def test_stability_denominators(self):
        samples = [b'\0\1\2'] * 7 + [b'\0\1\3']
        result = spc.stability(samples)
        self.assertAlmostEqual(result['all_byte_stability_pct'], 200 / 3)
        self.assertEqual(result['active_byte_stability_pct'], 50)
        self.assertFalse(result['exact_match'])
        self.assertIsNone(spc.stability([b'\0'] * 8)['active_byte_stability_pct'])

    def test_configuration_safety(self):
        c = json.loads((ROOT / 'configs/experiments.yaml').read_text())
        self.assertEqual(runner.validate(c), c)
        for field, value in [('seconds', 3600), ('cpu', True), ('variant', 'A1'), ('variant', 'A9'),
                             ('argv', ['http://host', '@@']), ('target', '/usr/bin/readelf'),
                             ('random_seed', 123), ('memory_mb', -1)]:
            changed = copy.deepcopy(c)
            changed[field] = value
            with self.assertRaises(ValueError, msg=field):
                runner.validate(changed)
        self.assertIn('@@', runner.command(c))

    def test_qemu_baseline_and_duration_guard(self):
        c = json.loads((ROOT / 'configs/experiments.yaml').read_text())
        q = copy.deepcopy(c)
        q.update(implementation='AFL++QEMU', variant='qemu', fuzzer_commit=runner.AFLPP_410C_COMMIT, qemu_trace_sha256='a' * 64,
                 target=str(Path(c['target']).parent / 'readelf'))
        self.assertEqual(runner.validate(q), q)
        argv = runner.command(q)
        self.assertNotIn('fuzzer_commit', runner.attested_keys(q))            # attestation describes the SPC fuzzer
        self.assertIn('fuzzer_commit', runner.attested_keys(c))
        self.assertEqual(argv[argv.index(q['fuzzer']) + 1], '-Q')            # -Q right after the fuzzer
        self.assertNotIn('-Q', runner.command(c))                              # never for the SPC fuzzers
        bad = [('fuzzer_commit', 'b' * 40), ('qemu_trace_sha256', None), ('target', c['target']),   # c's target is toTest
               ('implementation', 'SPFuzz++')]
        for field, value in bad:
            changed = copy.deepcopy(q)
            changed[field] = value
            with self.assertRaises(ValueError, msg=field):
                runner.validate(changed)
        spc_renamed = copy.deepcopy(c)
        spc_renamed['target'] = q['target']                                   # an SPC target must be named toTest
        with self.assertRaises(ValueError):
            runner.validate(spc_renamed)
        for approval, seconds, ok in ((None, 120, True), (None, 121, False), ('P1-speed-2026-11-21', 600, True),
                                      ('P1-speed-2026-11-21', 601, False), ('made-up', 60, False)):
            changed = copy.deepcopy(q)
            changed.update(seconds=seconds, duration_approval=approval)
            if ok:
                runner.validate(changed)
            else:
                with self.assertRaises(ValueError, msg=(approval, seconds)):
                    runner.validate(changed)
        with tempfile.TemporaryDirectory() as directory:
            fuzzer = Path(directory) / 'afl-fuzz'
            fuzzer.write_bytes(b'f')
            q2 = dict(q, fuzzer=str(fuzzer))
            self.assertEqual(runner.variant_errors(q2), ['afl-qemu-trace missing beside the fuzzer'])
            (Path(directory) / 'afl-qemu-trace').write_bytes(b'qemu')
            self.assertEqual(runner.variant_errors(q2), ['afl-qemu-trace hash mismatch'])
            q2['qemu_trace_sha256'] = runner.digest(Path(directory) / 'afl-qemu-trace')
            self.assertEqual(runner.variant_errors(q2), [])

    def test_sampler_map_size_and_v10_durations(self):
        c = json.loads((ROOT / 'configs/experiments.yaml').read_text())
        q = copy.deepcopy(c)
        q.update(implementation='AFL++QEMU', variant='qemu', fuzzer_commit=runner.AFLPP_410C_COMMIT, qemu_trace_sha256='a' * 64,
                 target=str(Path(c['target']).parent / 'readelf'))
        lib = str(Path(c['guest_root']) / 'bin' / 'exec_sampler.so')
        sampler = {'library': lib, 'sha256': 'b' * 64, 'every': 500, 'max_mb': 1500}
        for base in (c, q):
            ok = dict(base, sampler=dict(sampler))
            self.assertEqual(runner.validate(ok), ok)
            env = runner.run_environment(ok, '/x/out')
            self.assertEqual((env['AFL_CUSTOM_MUTATOR_LIBRARY'], env['SPFUZZ_SAMPLE_DIR'], env['SPFUZZ_SAMPLE_EVERY'],
                              env['SPFUZZ_SAMPLE_MAX_MB'], env['AFL_SKIP_BIN_CHECK']), (lib, '/x/out/samples', '500', '1500', '1'))
            self.assertNotIn('AFL_CUSTOM_MUTATOR_LIBRARY', runner.run_environment(base, '/x/out'))
        for key, value in (('library', '/etc/evil.so'), ('library', 'rel.so'), ('sha256', None), ('every', 0),
                           ('every', '5'), ('max_mb', 5000), ('extra', 1)):
            bad = dict(sampler)
            bad[key] = value
            with self.assertRaises(ValueError, msg=key):
                runner.validate(dict(c, sampler=bad))
        with self.assertRaises(ValueError):
            runner.validate(dict(c, sampler={k: v for k, v in sampler.items() if k != 'max_mb'}))
        m18 = dict(q, map_size=1 << 18)
        self.assertEqual(runner.validate(m18), m18)
        self.assertEqual(runner.run_environment(m18, '/o')['AFL_MAP_SIZE'], '262144')
        for bad in (dict(c, map_size=1 << 18), dict(q, map_size=1 << 17)):            # SPC fuzzer, or an unapproved size
            with self.assertRaises(ValueError):
                runner.validate(bad)
        for approval, seconds, ok in (('M1-mapsize-2026-11-22', 600, True), ('M1-mapsize-2026-11-22', 601, False),
                                      ('P2-coverage-2026-11-22', 1800, True), ('P2-coverage-2026-11-22', 1801, False),
                                      ('P4-blind-2026-11-22', 1800, True), ('P4-blind-2026-11-22', 1801, False)):
            changed = dict(c, seconds=seconds, duration_approval=approval)
            if ok:
                runner.validate(changed)
            else:
                with self.assertRaises(ValueError, msg=(approval, seconds)):
                    runner.validate(changed)

    @unittest.skipUnless(shutil.which('cc'), 'needs a C compiler')
    def test_exec_sampler_library(self):
        import ctypes, os, subprocess
        with tempfile.TemporaryDirectory() as directory:
            d = Path(directory)
            so = d / 'exec_sampler.so'
            subprocess.run(['cc', '-O2', '-shared', '-fPIC', '-o', str(so), str(ROOT / 'scripts/guest/exec_sampler.c')], check=True)
            (d / 's').mkdir()
            lib = ctypes.CDLL(str(so))
            lib.afl_custom_init.restype = ctypes.c_void_p
            lib.afl_custom_post_process.restype = ctypes.c_size_t
            lib.afl_custom_post_process.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t,
                                                    ctypes.POINTER(ctypes.c_char_p)]
            with patch.dict(os.environ, {'SPFUZZ_SAMPLE_DIR': str(d / 's'), 'SPFUZZ_SAMPLE_EVERY': '3',
                                         'SPFUZZ_SAMPLE_MAX_MB': '1'}):
                state = lib.afl_custom_init(None, 0)
            sizes = []
            for i in range(10):
                data = bytes([i]) * (400000 if i >= 6 else 5)
                buf = ctypes.create_string_buffer(data, len(data))
                out = ctypes.c_char_p()
                size = lib.afl_custom_post_process(state, ctypes.cast(buf, ctypes.c_char_p), len(data), ctypes.byref(out))
                self.assertEqual(size, len(data))                                    # never changes the size
                self.assertEqual(ctypes.cast(out, ctypes.c_void_p).value, ctypes.addressof(buf))   # same buffer
                sizes.append(size)
            lib.afl_custom_deinit(ctypes.c_void_p(state))
            names = sorted(p.name for p in (d / 's').iterdir())
            # every 3rd call: 0, 3, 6, 9; 6 and 9 are 400 kB each; cap 1 MiB = 1048576 -> 0, 3, 6 saved (800010 bytes), 9 still fits
            self.assertEqual(names, ['id-000000000000', 'id-000000000003', 'id-000000000006', 'id-000000000009'])
            self.assertEqual((d / 's' / 'id-000000000003').read_bytes(), bytes([3]) * 5)
            self.assertEqual((d / 's' / 'id-000000000006').read_bytes(), bytes([6]) * 400000)
            # a second instance with a cap that the 3rd sample exceeds writes the hidden marker and stops
            (d / 't').mkdir()
            with patch.dict(os.environ, {'SPFUZZ_SAMPLE_DIR': str(d / 't'), 'SPFUZZ_SAMPLE_EVERY': '1',
                                         'SPFUZZ_SAMPLE_MAX_MB': '1'}):
                state = lib.afl_custom_init(None, 0)
            for i in range(5):
                data = bytes([i]) * 500000
                buf = ctypes.create_string_buffer(data, len(data))
                lib.afl_custom_post_process(state, ctypes.cast(buf, ctypes.c_char_p), len(data), ctypes.byref(ctypes.c_char_p()))
            self.assertEqual(sorted(p.name for p in (d / 't').iterdir()), ['.cap-000000000002', 'id-000000000000', 'id-000000000001'])

    def test_cov_summary_union_and_labels(self):
        with tempfile.TemporaryDirectory() as directory:
            d = Path(directory)
            raw, cov = d / 'raw', d / 'cov'
            def run(run_id, impl, variant, rep, execs, samples=0, cap=False, map_size=None):
                r = raw / run_id
                (r / 'afl' / 'default').mkdir(parents=True)
                config = {'benchmark': 'readelf', 'implementation': impl, 'variant': variant, 'replicate': rep, 'seconds': 1800}
                if map_size:
                    config['map_size'] = map_size
                if samples or cap:
                    config['sampler'] = {'every': 500}
                    (r / 'samples').mkdir()
                    for i in range(samples):
                        (r / 'samples' / ('id-%012d' % (i * 500))).write_bytes(b'x')
                    if cap:
                        (r / 'samples' / '.cap-000000001500').write_bytes(b'')
                (r / 'manifest.json').write_text(json.dumps({'config': config, 'termination': 'natural', 'exit_code': 0}))
                (r / 'afl' / 'default' / 'fuzzer_stats').write_text('execs_done : %d\ncorpus_count : 7\n' % execs)
            run('a', 'SPFuzz++', 'original', 1, 2000, samples=3, cap=True)
            run('b', 'SPFuzz++', 'A3', 1, 4000, samples=2)
            run('c', 'AFL++QEMU', 'qemu', 1, 1000, map_size=1 << 18)
            arcs = {'q-a': ['f:1:0', 'f:2:0'], 's-a': ['f:2:0', 'f:3:1'], 's-b': ['f:1:0'], 'q-c': [], 'SEEDS': ['f:1:0']}
            report = {'runs': {}}
            for label, taken in arcs.items():
                (cov / label).mkdir(parents=True)
                (cov / label / 'taken-arcs.txt').write_text('\n'.join(sorted(taken)) + '\n')
                report['runs'][label] = {'totals': {'branch_arcs_taken': len(taken), 'branch_arcs_total': 10}}
            (cov / 'coverage.json').write_text(json.dumps(report))
            out = covsummary.analyze(str(raw), [str(cov)])
            rows = {r['id']: r for r in out['runs']}
            self.assertEqual((rows['a']['arcs_queue'], rows['a']['arcs_sample'], rows['a']['arcs_union']), (2, 2, 3))   # union, not sum
            self.assertEqual(rows['a']['arcs_queue_per_1000_execs'], 1.0)
            self.assertEqual((rows['a']['samples'], rows['a']['sampler_capped_at']), (3, ['.cap-000000001500']))
            self.assertEqual((rows['b']['fuzzer'], rows['b']['arcs_queue'], rows['b']['arcs_union']), ('SPFuzz++/A3', None, 1))
            self.assertEqual((rows['c']['fuzzer'], rows['c']['arcs_queue'], rows['c']['arcs_union']), ('AFL++QEMU/m18', 0, 0))
            self.assertEqual(out['seed_baselines'], {'SEEDS': 1})
            self.assertEqual(out['by_target']['readelf']['SPFuzz++']['arcs_union']['median'], 3)
            report['runs']['q-a']['totals']['branch_arcs_taken'] = 3                       # totals must match the arc list
            (cov / 'coverage.json').write_text(json.dumps(report))
            with self.assertRaises(ValueError):
                covsummary.analyze(str(raw), [str(cov)])

    def test_sampler_overhead_first_window(self):
        with tempfile.TemporaryDirectory() as directory:
            raw = Path(directory)
            header = '# relative_time, cycles_done, cur_item, corpus_count, pending_total, pending_favs, map_size, saved_crashes, ' \
                     'saved_hangs, max_depth, execs_per_sec, total_execs, edges_found\n'
            def run(run_id, impl, variant, sampler, rows):
                d = raw / run_id / 'afl' / 'default'
                d.mkdir(parents=True)
                config = {'benchmark': 'readelf', 'implementation': impl, 'variant': variant, 'replicate': 1}
                if sampler:
                    config['sampler'] = {'every': 500}
                (raw / run_id / 'manifest.json').write_text(json.dumps({'config': config}))
                (d / 'plot_data').write_text(header + ''.join('%d, 0, 0, 1, 0, 0, 0.1%%, 0, 0, 1, 9.9, %d, 5\n' % r for r in rows))
            run('p1-readelf-spc-r1', 'SPFuzz++', 'original', False, [(300, 3000), (600, 6000)])
            run('p2-readelf-spc-r1', 'SPFuzz++', 'original', True, [(0, 0), (590, 2950), (610, 9999), (1800, 50000)])
            run('p4-readelf-blind-r1', 'SPFuzz++', 'A3', True, [(600, 1200)])
            run('m1-readelf-qemu18-r1', 'AFL++QEMU', 'qemu', False, [(600, 1)])             # other stages ignored
            out = overhead.analyze(str(raw), 600)
            rows = {r['id']: r for r in out['runs']}
            self.assertEqual(sorted(rows), ['p1-readelf-spc-r1', 'p2-readelf-spc-r1', 'p4-readelf-blind-r1'])
            self.assertEqual(rows['p1-readelf-spc-r1']['execs_per_s'], 10.0)
            self.assertEqual((rows['p2-readelf-spc-r1']['time_s'], rows['p2-readelf-spc-r1']['execs_per_s']), (590, 5.0))  # last row <= limit
            self.assertEqual(rows['p4-readelf-blind-r1']['fuzzer'], 'SPFuzz++/A3')
            self.assertEqual(out['cells']['readelf SPFuzz++ sampler']['median'], 5.0)
            self.assertEqual(out['cells']['readelf SPFuzz++ no-sampler']['median'], 10.0)

    def test_p1_speed_steady_window_and_ratios(self):
        with tempfile.TemporaryDirectory() as directory:
            raw = Path(directory)
            header = '# relative_time, cycles_done, cur_item, corpus_count, pending_total, pending_favs, map_size, saved_crashes, ' \
                     'saved_hangs, max_depth, execs_per_sec, total_execs, edges_found\n'
            def run(name, fuzzer, rep, rate_late):
                d = raw / name / 'afl' / 'default'
                d.mkdir(parents=True)
                rows = [(0, 0), (30, 300), (540, 300 + 510 * 10), (600, 300 + 510 * 10 + 60 * rate_late)]  # slow start, then rate_late
                (d / 'plot_data').write_text(header + ''.join('%d, 0, 0, 1, 0, 0, 1%%, 0, 0, 1, 1.0, %d, 1\n' % r for r in rows))
                (d / 'fuzzer_stats').write_text('execs_done        : %d\nrun_time          : 600\nexecs_per_sec     : 9.0\n'
                                                'corpus_count      : 5\nstability         : 100.00%%\n' % rows[-1][1])
                (raw / name / 'manifest.json').write_text(json.dumps({'config': {'benchmark': 'readelf', 'implementation': fuzzer,
                                                                                  'replicate': rep}, 'termination': 'natural'}))
            for rep, (a, b) in enumerate(((300, 100), (200, 100), (400, 50)), start=1):
                run('p1-readelf-spc-r%d' % rep, 'SPFuzz++', rep, a)
                run('p1-readelf-qemu-r%d' % rep, 'AFL++QEMU', rep, b)
            (raw / 'other-run').mkdir()                                          # prefix filter
            r = p1speed.analyze(raw, 'p1-', window=60)
            self.assertEqual(len(r['runs']), 6)
            first = [x for x in r['runs'] if x['id'] == 'p1-readelf-spc-r1'][0]
            self.assertEqual((first['steady_execs_per_s'], first['steady_span_s']), (300.0, 60.0))   # last 60 s only, not the slow start
            self.assertEqual(first['overall_execs_per_s'], round((300 + 5100 + 18000) / 600.0, 2))
            e = r['by_target']['readelf']
            self.assertEqual((e['median_SPFuzz++'], e['median_AFL++QEMU'], e['ratio_of_medians']), (300.0, 100.0, 3.0))
            self.assertEqual(e['paired_ratio_min_max'], [2.0, 8.0])

    def test_natural_exit_sends_no_signal_and_command_uses_V(self):
        c = json.loads((ROOT / 'configs/experiments.yaml').read_text())
        argv = runner.command(c)
        self.assertEqual(argv[argv.index('-V') + 1], str(c['seconds']))
        with tempfile.TemporaryDirectory() as directory:
            c.update(seconds=1, output=str(Path(directory) / 'run'))
            # Exits by itself like afl-fuzz -V; any SIGINT would exit 7 and fail the assertions.
            stub = ('import signal,sys,time; signal.signal(signal.SIGINT,lambda *a:sys.exit(7)); time.sleep(1.5)')
            with patch.object(runner, 'command', return_value=[sys.executable, '-c', stub]):
                manifest = runner.run(c)
            self.assertEqual(manifest['termination'], 'natural')
            self.assertEqual(manifest['exit_code'], 0)
            self.assertIn('console_bytes_total', manifest)
            self.assertNotIn('forced_kill', manifest)

    def test_console_is_capped_and_tail_kept(self):
        import io
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(runner, 'CONSOLE_CAP', 10), patch.object(runner, 'TAIL_BYTES', 4):
                console = runner.Console(io.BufferedReader(io.BytesIO(b'0123456789abcdefghij' * 50)),
                                         Path(directory) / 'c.log', Path(directory) / 't.log')
                console.run()
            self.assertEqual((Path(directory) / 'c.log').read_bytes(), b'0123456789')
            self.assertEqual((Path(directory) / 't.log').read_bytes(), b'ghij')
            self.assertEqual(console.total, 1000)

    def _gate(self, stub_body, seed_contents):
        """Run trace_gate.main() against a fake batch-mode afl-showmap; return the summary."""
        with tempfile.TemporaryDirectory() as directory:
            d = Path(directory)
            (d / 'seeds').mkdir()
            for i, content in enumerate(seed_contents):
                (d / 'seeds' / ('s%d' % i)).write_bytes(content)
            stub = d / 'fake-showmap'
            stub.write_text('#!' + sys.executable + '\n' + 'import sys,hashlib,os\n'
                            'print("stub stdout so the log tail is non-empty")\n'
                            'a=sys.argv; indir=a[a.index("-i")+1]; outdir=a[a.index("-o")+1]; tgt=a[a.index("--")+1]\n'
                            'traced=os.path.basename(tgt)=="toTest"\n'
                            'for name in sorted(os.listdir(indir)):\n'
                            '    data=open(os.path.join(indir,name),"rb").read(); out=os.path.join(outdir,name)\n'
                            + ''.join('    ' + line + '\n' for line in stub_body.splitlines()))
            stub.chmod(0o755)
            argv = ['gate', '--showmap', str(stub), '--target', str(d / 'toTest'), '--control-target', str(d / 'ctrl'),
                    '--seeds', str(d / 'seeds'), '--out', str(d / 'out'), '--stability-seeds', '2', '--repeats', '3',
                    '--control-seeds', '2']
            with patch.object(sys, 'argv', argv), patch('builtins.print'):
                gate.main()
            return json.loads((d / 'out' / 'gate.json').read_text())['summary']

    def test_trace_gate_good_channel(self):
        body = ('h=int(hashlib.sha256(data).hexdigest()[:6],16)\n'
                'lines=["0:1"]+(["%d:1"%(h+i) for i in range(5)] if traced else [])\n'
                'open(out,"w").write("\\n".join(lines)+"\\n")\n')
        summary = self._gate(body, [b'aaa', b'bbb', b'ccc'])
        self.assertEqual(summary['seeds_with_map'], 3)
        self.assertEqual(summary['seeds_nonempty_feedback'], 3)
        self.assertEqual(summary['distinct_maps_among_seeds'], 3)
        self.assertEqual(summary['stability_seeds_identical_maps'], 2)
        self.assertEqual(summary['control_nonempty_feedback'], 0)

    def test_trace_gate_flags_broken_channels(self):
        # Unstable: map depends on the pid. Constant: same map for every input. Empty: never any feedback.
        unstable = 'open(out,"w").write("0:1\\n%d:1\\n" % os.getpid())\n'
        summary = self._gate(unstable, [b'aaa', b'bbb'])
        self.assertEqual(summary['stability_seeds_identical_maps'], 0)
        constant = 'open(out,"w").write("0:1\\n7:1\\n" if traced else "0:1\\n7:1\\n")\n'
        summary = self._gate(constant, [b'aaa', b'bbb'])
        self.assertEqual(summary['distinct_maps_among_seeds'], 1)
        self.assertEqual(summary['control_nonempty_feedback'], 2)  # a control with feedback must be visible
        empty = 'open(out,"w").write("0:1\\n")\n'
        summary = self._gate(empty, [b'aaa', b'bbb'])
        self.assertEqual(summary['seeds_nonempty_feedback'], 0)

    def test_trace_lines_groups_and_distinction(self):
        seed_a, seed_b = 'execve brk mmap read close', 'execve brk mmap read write close'
        lines = [seed_a] * 8 + [seed_b] * 8 + [seed_a] * 3 + [seed_b] * 5 + ['']
        report = tracelines.analyze(lines, 8)
        self.assertEqual(report['lines'], 25)
        self.assertEqual(report['empty_lines'], 1)  # an execution without events must be visible
        self.assertEqual(report['distinct_lines'], 3)  # seed_a, seed_b, empty
        self.assertEqual(report['runs_of_expected_group_size'], 2)
        self.assertEqual(report['run_length_histogram'], {1: 1, 3: 1, 5: 1, 8: 2})
        self.assertEqual(report['events_per_line']['max'], 6)
        # An unstable trace (a different line every time) has no run longer than 1.
        unstable = tracelines.analyze(['a b %d' % i for i in range(10)], 8)
        self.assertEqual(unstable['runs_of_expected_group_size'], 0)
        self.assertEqual(unstable['distinct_lines'], 10)

    def test_gcov_parser_counts_lines_and_branch_arcs(self):
        text = ("        -:    0:Source:readelf.c\n"
                "        5:   10:int f(int a)\n"
                "        -:   11:{\n"
                "    #####:   12:  if (a)\n"
                "branch  0 taken 3\n"
                "branch  1 never executed\n"
                "        2*:   13:x();\n"
                "call    0 returned 100%\n"
                "    =====:   14:y();\n"
                "branch  0 taken 0 (throw)\n")
        total, executed, arcs = gcovreplay.parse_gcov(text)
        self.assertEqual((total, executed), (4, 2))
        self.assertEqual(arcs, [(12, 0, True), (12, 1, False), (14, 0, False)])

    def _stub(self, directory, name, body):
        path = Path(directory) / name
        path.write_text('#!' + sys.executable + '\n' + body)
        path.chmod(0o755)
        return path

    def test_gcov_replay_pipeline_and_equivalence(self):
        with tempfile.TemporaryDirectory() as directory:
            d = Path(directory)
            tree = d / 'tree'
            tree.mkdir()
            (tree / 'a.gcno').write_bytes(b'gcno')
            (tree / 'a.c').write_text('int a;\n')
            queue = d / 'queue'
            queue.mkdir()
            (queue / 'id:000000').write_bytes(b'one')
            (queue / 'id:000001').write_bytes(b'two')
            (queue / 'README.txt').write_text('skipped')
            cov = self._stub(d, 'cov', 'import os,sys\n'
                             'p=os.path.join(os.environ["GCOV_PREFIX"],"home","x"); os.makedirs(p,exist_ok=True)\n'
                             'open(os.path.join(p,"a.gcda"),"wb").write(b"x"); sys.stdout.write("same")\n'
                             'q=os.path.join(os.environ["GCOV_PREFIX"],"home","y","lib"); os.makedirs(q,exist_ok=True)\n'
                             'open(os.path.join(q,"other.gcda"),"wb").write(b"y")\n')
            same = self._stub(d, 'same', 'import sys\nsys.stdout.write("same")\n')
            other = self._stub(d, 'other', 'import sys\nsys.stdout.write("different")\n')
            gcov = self._stub(d, 'gcov', 'import os,sys\n'
                              'o=sys.argv[sys.argv.index("-o")+1]; src=sys.argv[-1]; hit=os.path.exists(os.path.join(o,"a.gcda"))\n'
                              'open(src+".gcov","w").write("        1:    1:int a;\\nbranch  0 taken %d\\nbranch  1 taken 0\\n" % (4 if hit else 0))\n'
                              'open("stdio.h.gcov","w").write("        1:    1:x\\nbranch  0 taken 9\\n")\n')
            for target, expected_mismatches in ((same, 0), (other, 2)):
                out = d / ('out%d' % expected_mismatches)
                argv = ['gcov_replay', '--cov-binary', str(cov), '--gcno-dir', str(tree), '--out', str(out),
                        '--run', 'EMPTY=', '--run', 'R1=' + str(queue), '--gcov', str(gcov),
                        '--compare-target', str(target), '--compare-inputs', str(queue)]
                with patch.object(sys, 'argv', argv), patch('builtins.print'):
                    gcovreplay.main()
                report = json.loads((out / 'coverage.json').read_text())
                self.assertEqual(report['equivalence']['mismatches'], expected_mismatches)
                empty, r1 = report['runs']['EMPTY'], report['runs']['R1']
                self.assertEqual(empty['totals']['branch_arcs_taken'], 0)
                self.assertEqual(r1['totals']['branch_arcs_taken'], 1)
                self.assertEqual(r1['totals']['branch_arcs_total'], 2)   # denominator is the same with or without counters
                self.assertEqual(empty['totals']['branch_arcs_total'], 2)
                self.assertEqual(r1['replay']['inputs'], 2)            # README.txt is not an input
                self.assertEqual(r1['counters_of_objects_without_gcno_ignored']['count'], 1)  # other.gcda is not ours
                self.assertIn('stdio.h', r1['headers_excluded'])       # headers never enter the primary metric
                self.assertEqual((out / 'R1' / 'taken-arcs.txt').read_text().strip(), 'a.c:1:0')

    def test_gcov_intermediate_parser(self):
        text = ("file:/src/a.c\nfunction:1,1,main\nlcount:1,4\nlcount:2,0\nbranch:1,taken\nbranch:1,nottaken\n"
                "branch:2,notexec\nfile:/usr/include/stdio.h\nlcount:9,1\nbranch:9,taken\n")
        records = gcovreplay.parse_intermediate(text)
        self.assertEqual(records['/src/a.c'], (2, 1, [(1, 0, True), (1, 1, False), (2, 0, False)]))
        self.assertEqual(records['/usr/include/stdio.h'], (1, 1, [(9, 0, True)]))

    def test_gcov_replay_multi_directory_intermediate(self):
        with tempfile.TemporaryDirectory() as directory:
            d = Path(directory)
            for sub, stem in (('pkg/build/src', 'a'), ('pkg/build/lib', 'b')):
                (d / sub).mkdir(parents=True)
                (d / sub / (stem + '.gcno')).write_bytes(b'gcno')
            queue = d / 'queue'
            queue.mkdir()
            (queue / 'id:000000').write_bytes(b'one')
            # Counters land under the build path; a foreign library writes its own; nothing is written without the env marker.
            cov = self._stub(d, 'cov', 'import os,sys\n'
                             'if os.environ.get("LD_LIBRARY_PATH") != "/marker": sys.exit(0)\n'
                             'r=os.environ["GCOV_PREFIX"]\n'
                             'for sub,stem in (("home/x/pkg/build/src","a"),("home/x/pkg/build/lib","b"),("home/x/libctf","z")):\n'
                             '    os.makedirs(os.path.join(r,sub),exist_ok=True); open(os.path.join(r,sub,stem+".gcda"),"wb").write(b"x")\n')
            gcov = self._stub(d, 'gcov', 'import os,sys\n'
                              'assert sys.argv[1:3]==["-i","-b"]  # gcov 7 writes branch records in -i only with -b\n'
                              'o=sys.argv[sys.argv.index("-o")+1]; src=sys.argv[-1]; stem=src[:-2]; hit=os.path.exists(os.path.join(o,stem+".gcda"))\n'
                              'open(src+".gcov","w").write("file:/b/%s\\nlcount:1,%d\\nbranch:1,%s\\nbranch:1,nottaken\\n'
                              'file:/usr/include/x.h\\nlcount:3,1\\nbranch:3,taken\\n" % (src, 1 if hit else 0, "taken" if hit else "notexec"))\n')
            out = d / 'out'
            argv = ['gcov_replay', '--cov-binary', str(cov), '--gcno-dir', str(d / 'pkg/build/src'),
                    '--gcno-dir', str(d / 'pkg/build/lib'), '--gcov-format', 'intermediate', '--env', 'LD_LIBRARY_PATH=/marker',
                    '--out', str(out), '--run', 'EMPTY=', '--run', 'R1=' + str(queue), '--gcov', str(gcov)]
            with patch.object(sys, 'argv', argv), patch('builtins.print'):
                gcovreplay.main()
            report = json.loads((out / 'coverage.json').read_text())
            empty, r1 = report['runs']['EMPTY'], report['runs']['R1']
            self.assertEqual(sorted(r1['per_file']), ['lib/b.c', 'src/a.c'])
            self.assertEqual((r1['totals']['branch_arcs_taken'], r1['totals']['branch_arcs_total']), (2, 4))
            self.assertEqual((empty['totals']['branch_arcs_taken'], empty['totals']['branch_arcs_total']), (0, 4))
            self.assertEqual(r1['counter_mapping']['counter_dirs'], {'src': 'home/x/pkg/build/src', 'lib': 'home/x/pkg/build/lib'})
            self.assertEqual(r1['counters_of_objects_without_gcno_ignored']['count'], 1)
            self.assertIn('src/x.h', r1['headers_excluded'])
            self.assertEqual(report['identity']['replay_env_added'], {'LD_LIBRARY_PATH': '/marker'})
            self.assertEqual((out / 'R1' / 'taken-arcs.txt').read_text().split(), ['lib/b.c:1:0', 'src/a.c:1:0'])
            # Without the environment the build writes no counters: zero coverage, same denominator (not an error).
            out2 = d / 'out2'
            argv2 = [a for a in argv if a not in ('--env', 'LD_LIBRARY_PATH=/marker')]
            argv2[argv2.index(str(out))] = str(out2)
            with patch.object(sys, 'argv', argv2), patch('builtins.print'):
                gcovreplay.main()
            r1b = json.loads((out2 / 'coverage.json').read_text())['runs']['R1']
            self.assertEqual((r1b['totals']['branch_arcs_taken'], r1b['totals']['branch_arcs_total']), (0, 4))

    def test_gcov_counter_assignment_refuses_ambiguity(self):
        with tempfile.TemporaryDirectory() as directory:
            d = Path(directory)
            for sub in ('one/src', 'two/src'):
                (d / sub).mkdir(parents=True)
                (d / sub / 'a.gcno').write_bytes(b'gcno')
            specs = gcovreplay.parse_specs([str(d / 'one/src'), str(d / 'two/src')])
            self.assertEqual([s['label'] for s in specs], ['one/src', 'two/src'])
            root = d / 'gcda'
            (root / 'home/x/src').mkdir(parents=True)
            (root / 'home/x/src/a.gcda').write_bytes(b'x')
            with self.assertRaises(RuntimeError):
                gcovreplay.assign_counters(specs, root)       # tail 'src' fits both equally
            (root / 'home/x/one/src').mkdir(parents=True)
            (root / 'home/x/src/a.gcda').unlink()
            (root / 'home/x/one/src/a.gcda').write_bytes(b'x')
            owner, ignored = gcovreplay.assign_counters(specs, root)
            self.assertEqual({specs[i]['label']: str(p.relative_to(root)) for i, p in owner.items()}, {'one/src': 'home/x/one/src'})

    def test_probe_stability_counts_and_denominators(self):
        with tempfile.TemporaryDirectory() as directory:
            d = Path(directory)
            def write(seed, k, entries, events):
                body = ''.join('%d:%d\n' % e for e in entries) + '# status 0 window=1 full=1 grams_n=128\n# events %d total_length 9\n' % events
                (d / ('rep-%s-%d.map' % (seed, k))).write_text(body)
            for k in range(1, 9):
                write('id:000000,orig:a', k, [(5, 1), (9, 2)], 70)        # stable
                write('b', k, [(5, 1), (9, 2 if k < 8 else 3)], 70)      # one count changes in repeat 8
                write('c', k, [], 10 if k < 8 else 11)                   # empty map, but the event count changes
            (d / 'seed-b.map').write_text('5:1\n')                       # not a repeat file: ignored
            r = probestab.analyze(d, map_bytes=100)
            self.assertEqual((r['seeds'], r['repeats_per_seed'], r['seeds_identical']), (3, [8], 1))
            self.assertEqual(r['active_entry_stability_pct'], 75.0)      # 3 of 4 active entries steady
            self.assertEqual(r['whole_map_byte_stability_pct'], round(100 * (1 - 1 / 300.0), 5))
            self.assertEqual(r['empty_map_seeds'], 1)
            self.assertEqual(r['distinct_maps_across_seeds'], 2)         # a and b start with the same map
            self.assertEqual(sorted(r['unstable_seeds']), ['b', 'c'])
            self.assertEqual(r['per_seed']['b']['distinct_maps'], 2)

    def test_probe_report_additivity_and_breakage(self):
        window = {'s1': {10: 1, 20: 2}, 's2': {10: 1, 30: 1}}
        full = {'s1': {0: 1}, 's2': {262144: 1}}
        base = {n: probereport.add_maps(window[n], full[n]) for n in window}
        variants = {'base': (base, {}), 'A1': (window, {'s1': [window['s1'], window['s1']]}), 'A3': (full, {})}
        report = probereport.analyze(variants)
        self.assertEqual(report['additivity']['base == A1 + A3']['seeds_violating'], 0)
        self.assertEqual(report['variants']['A3']['distinct_maps_among_seeds'], 2)
        self.assertEqual(report['variants']['A3']['cells_beyond_map_end_seen'], 1)   # index MAP_SIZE is one past the map
        self.assertEqual(report['variants']['A1']['repeat_seeds_identical'], 1)
        # A switch that removes the wrong thing (A1 also loses a window cell) must be caught.
        broken = {'s1': {10: 1}, 's2': {10: 1, 30: 1}}
        bad = probereport.analyze({'base': (base, {}), 'A1': (broken, {}), 'A3': (full, {})})
        self.assertEqual(bad['additivity']['base == A1 + A3']['seeds_violating'], 1)
        # Unstable repeats are reported.
        unstable = probereport.analyze({'A1': (window, {'s1': [{1: 1}, {2: 1}]})})
        self.assertEqual(unstable['variants']['A1']['repeat_seeds_identical'], 0)

    def test_variant_label_must_match_binary(self):
        c = json.loads((ROOT / 'configs/experiments.yaml').read_text())
        good = dict(c, variant='A1', variant_defines='-DSPC_USE_FULL=0', fuzzer_provenance='rebuilt-from-archived-source')
        self.assertEqual(runner.validate(dict(good))['variant'], 'A1')
        for field, value in [('variant_defines', '-DSPC_USE_FULL=2'), ('fuzzer_provenance', 'archived-vm-binary')]:
            with self.assertRaises(ValueError, msg=field):
                runner.validate(dict(good, **{field: value}))
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / 'bin').mkdir()
            cfg = dict(good, guest_root=directory, fuzzer_sha256='a' * 64)
            self.assertTrue(runner.variant_errors(cfg))                     # no table yet
            (Path(directory) / 'bin' / 'variants.txt').write_text('A1|-DSPC_USE_FULL=0|' + 'a' * 64 + '\nbase||' + 'b' * 64 + '\n')
            self.assertEqual(runner.variant_errors(cfg), [])
            self.assertTrue(runner.variant_errors(dict(cfg, fuzzer_sha256='b' * 64)))   # label on someone else's binary
            self.assertTrue(runner.variant_errors(dict(cfg, variant='A3', variant_defines='-DSPC_USE_WINDOW=0')))  # not in table

    def test_pilot_summary_table(self):
        import subprocess
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cov = {'runs': {'SEEDS': {'totals': {'branch_arcs_taken': 100}}}}
            for cond, rep, arcs in (('A1', 1, 130), ('A1', 2, 150), ('A3', 1, 100)):
                name = 'pilot1-%s-r%d' % (cond, rep)
                d = root / 'results' / 'raw' / name / 'afl' / 'default'
                d.mkdir(parents=True)
                (d / 'fuzzer_stats').write_text('execs_done : 5\ncorpus_count : 7\nbitmap_cvg : 1.00%\n')
                (root / 'results' / 'raw' / name / 'manifest.json').write_text(
                    json.dumps({'status': 'PREPARED BUT UNTESTED', 'termination': 'natural', 'exit_code': 0}))
                cov['runs'][name] = {'totals': {'branch_arcs_taken': arcs, 'branch_pct': arcs / 100.0}}
            (root / 'cov.json').write_text(json.dumps(cov))
            subprocess.run([sys.executable, str(ROOT / 'scripts/analysis/pilot_summary.py'), str(root), 'cov.json'],
                           check=True, stdout=subprocess.DEVNULL)
            summary = json.loads((root / 'results' / 'pilot-all-summary.json').read_text())
            self.assertEqual(summary['by_condition']['A1']['median'], 140)
            self.assertEqual(summary['by_condition']['A1']['gain_over_seeds_median'], 40)
            self.assertEqual(summary['by_condition']['A3']['n'], 1)

    def test_pilot_stats_known_values(self):
        # Complete separation of 4 vs 4: exact two-sided p = 2/C(8,4) = 2/70; A12 = 1; ties give midranks.
        self.assertAlmostEqual(pilotstats.exact_mwu_p([5, 6, 7, 8], [1, 2, 3, 4]), 2 / 70.0)
        self.assertEqual(pilotstats.a12([5, 6, 7, 8], [1, 2, 3, 4]), 1.0)
        self.assertEqual(pilotstats.a12([1, 2], [1, 2]), 0.5)
        self.assertEqual(pilotstats.midranks([10, 20, 20, 30]), [1.0, 2.5, 2.5, 4.0])
        self.assertEqual(pilotstats.exact_mwu_p([1, 1, 1], [1, 1, 1]), 1.0)          # identical samples: no evidence
        self.assertEqual(pilotstats.holm([0.01, 0.04, 0.03]), [0.03, 0.06, 0.06])    # Holm step-down, monotone
        report = pilotstats.analyze({'base': [10, 11, 12, 13], 'X': [20, 21, 22, 23]}, 5, 'base')
        self.assertEqual(report['versus']['X']['median_diff_vs_base'], 10)
        self.assertEqual(report['by_condition']['base']['median_gain_over_seeds'], 6.5)
        self.assertGreater(report['versus']['X']['bootstrap95'][0], 0)

    def test_fuzzer_identity(self):
        sha = 'a' * 40
        self.assertEqual(runner.fuzzer_identity_errors({'fuzzer_commit': sha}), [])
        self.assertEqual(runner.fuzzer_identity_errors(
            {'fuzzer_commit': None, 'fuzzer_provenance': 'archived-vm-binary'}), [])
        self.assertEqual(runner.fuzzer_identity_errors(
            {'fuzzer_commit': None, 'fuzzer_provenance': 'rebuilt-from-archived-source'}), [])
        for bad in ({'fuzzer_commit': None}, {'fuzzer_commit': 'REPLACE_AFTER_BUILD'},
                    {'fuzzer_commit': None, 'fuzzer_provenance': 'unknown'},
                    {'fuzzer_commit': 'A' * 40}, {'fuzzer_commit': 7}):
            self.assertTrue(runner.fuzzer_identity_errors(bad), bad)

    def test_corpus_and_parser(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / 'one').write_bytes(b'a')
            first = runner.corpus_digest(path)
            (path / 'one').write_bytes(b'b')
            self.assertNotEqual(first, runner.corpus_digest(path))
            (path / 'link').symlink_to(path / 'one')
            with self.assertRaises(ValueError):
                runner.corpus_digest(path)
            (path / 'stats').write_text('execs_done : 10\nexecs_per_sec : 2.5\n')
            self.assertEqual(runner.stats(path / 'stats')['execs_done'], '10')

    def test_acquisition_cap_and_no_overwrite(self):
        import io
        with tempfile.TemporaryDirectory(dir=str(ROOT)) as directory:
            dest = Path(directory) / 'file'
            with patch.object(acquisition.urllib.request, 'urlopen', return_value=io.BytesIO(b'12345')):
                with self.assertRaises(ValueError):
                    acquisition.fetch('https://example.invalid', dest, 4)
            self.assertFalse(dest.exists())
            with patch.object(acquisition.urllib.request, 'urlopen', return_value=io.BytesIO(b'1234')):
                self.assertEqual(acquisition.fetch('https://example.invalid', dest, 4)['bytes'], 4)
            with self.assertRaises(ValueError):
                acquisition.fetch('https://example.invalid', dest, 4)

    def test_bounded_process_and_analysis_fixture(self):
        # Benign fixture only: no upstream binary, tracing or fuzzing executes.
        with tempfile.TemporaryDirectory() as directory:
            c = json.loads((ROOT / 'configs/experiments.yaml').read_text())
            c.update(seconds=2, output=str(Path(directory) / 'run'))
            stub = ('import pathlib,signal,sys,time; '
                    'signal.signal(signal.SIGINT,lambda *a:sys.exit(7)); signal.signal(signal.SIGTERM,lambda *a:sys.exit(7)); '
                    'import subprocess; subprocess.Popen(["sleep", "30"]); '
                    'pathlib.Path("afl").mkdir(); '
                    'pathlib.Path("afl/fuzzer_stats").write_text("execs_done : 10\\nexecs_per_sec : 2.5\\npaths_total : 1\\n"); '
                    'time.sleep(30)')
            with patch.object(runner, 'command', return_value=[sys.executable, '-c', stub]), \
                    patch.object(runner, 'GRACE_S', 1):
                manifest = runner.run(c)
            # The stub exits 7 on SIGINT/SIGTERM: the runner must SIGKILL, never signal the handler.
            self.assertEqual(manifest['termination'], 'fallback-sigkill')
            self.assertEqual(manifest['exit_code'], -9)
            self.assertFalse(manifest['final_stats_flushed'])
            self.assertEqual(manifest['status'], 'PREPARED BUT UNTESTED')
            self.assertLess(manifest['elapsed_s'], 12)
            rows = [json.loads(x) for x in (Path(c['output']) / 'resources.jsonl').read_text().splitlines()]
            self.assertGreaterEqual(len(rows), 1)
            self.assertTrue(any(r['descendants'] >= 1 for r in rows))  # the stub's sleep child is in the tree
            self.assertGreater(max(r['root_rss_pages'] for r in rows), 0)
            self.assertIn('cpu_model', manifest['host_facts_start'])
            self.assertTrue((Path(c['output']) / 'logs' / 'dmesg-after.txt').exists())
            self.assertEqual(analysis.summarize(Path(c['output']))['reported_execs_per_sec'], 2.5)
            with self.assertRaises(FileExistsError):
                runner.run(c)


if __name__ == '__main__':
    unittest.main()
