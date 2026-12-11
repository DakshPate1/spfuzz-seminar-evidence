#!/usr/bin/env python3
"""Single bounded local campaign. JSON is used as a dependency-free YAML subset."""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import subprocess
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
# afl-fuzz is started with -V <seconds>, but AFL++ only checks that deadline between queue entries, so a slow run
# can overrun it. NEVER send SIGINT/SIGTERM to this fuzzer: its stop handler (afl_states_stop) kills child_pid
# unconditionally (observed: whole guest login session and the runner killed). After this grace period the
# fallback is SIGKILL of the fuzzer's own process group, which skips the handler. The manifest records it.
GRACE_S = 15
PROVENANCE_VALUES = ('archived-vm-binary', 'rebuilt-from-archived-source')
# Ablation variants of the SPC feedback (docs/ablation-switches.md): id -> compile-time defines. A variant label is only
# accepted together with a binary whose hash is recorded for exactly these defines in <guest_root>/bin/variants.txt.
VARIANTS = {'original': '', 'A1': '-DSPC_USE_FULL=0', 'A2': '-DGRAMS_N=256 -DSPC_USE_FULL=0',
            'A3': '-DSPC_USE_WINDOW=0', 'A0c': '-DSPC_USE_FULL=2', 'A3c': '-DSPC_USE_WINDOW=0 -DSPC_USE_FULL=2'}
# v9 (2026-11-21): same-generation emulation baseline for the paper's Table 2 (SPFuzz++ vs AFL++QEMU). Vanilla AFL++ 4.10c built
# from the v4.10c tag in the guest; afl-qemu-trace (qemuafl e63c9af193) must sit beside afl-fuzz with the configured hash.
AFLPP_410C_COMMIT = '775861ea94d00672c9e868db329073afd699b994'
IMPLEMENTATIONS = ('SPFuzz', 'SPFuzz++', 'AFL++QEMU')
# Duration guard: 120 s unless the config names a budget the operator approved; each entry is the approved maximum.
MAX_SECONDS = 120
APPROVED_DURATIONS = {'P1-speed-2026-11-21': 600,
                      # v10 (2026-11-22), approved by the operator in chat: M1 map-size check, P2 coverage, P4 blind baseline.
                      'M1-mapsize-2026-11-22': 600, 'P2-coverage-2026-11-22': 1800, 'P4-blind-2026-11-22': 1800}
# v10: optional executed-input sampler (scripts/guest/exec_sampler.c, an AFL++ custom-mutator library that only implements
# post_process and never changes an input). Config 'sampler': {library, sha256, every, max_mb}; the runner sets
# AFL_CUSTOM_MUTATOR_LIBRARY and SPFUZZ_SAMPLE_{DIR,EVERY,MAX_MB} and creates <output>/samples.
SAMPLER_KEYS = ('library', 'sha256', 'every', 'max_mb')
# v10: optional AFL_MAP_SIZE for the AFL++QEMU baseline only (M1: 2^18 = SPFuzz++'s map, needs an afl-qemu-trace built for it).
ALLOWED_MAP_SIZES = (1 << 18,)
# A degenerate variant (observed: untraced control, empty feedback map) made AFL++ print ~60 MB/s, 3.7-4.7 GB per minute.
# console.log keeps the first CONSOLE_CAP bytes; console-tail.log keeps the last TAIL_BYTES; the manifest records the total.
CONSOLE_CAP = 64 * 1024**2
TAIL_BYTES = 1024**2


def digest(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def corpus_digest(path):
    base = Path(path)
    entries = []
    for p in sorted(base.rglob('*')):
        if p.is_symlink():
            raise ValueError('symlink in corpus')
        if p.is_file():
            entries.append([p.relative_to(base).as_posix(), digest(p)])
    if not entries:
        raise ValueError('empty corpus')
    return hashlib.sha256(json.dumps(entries, separators=(',', ':')).encode()).hexdigest()


def contained(path, base):
    resolved = Path(path).resolve()
    resolved.relative_to(Path(base).resolve())
    return resolved


def validate(c):
    required = ('id', 'question', 'benchmark', 'target', 'target_sha256', 'argv',
                'fuzzer', 'fuzzer_sha256', 'fuzzer_commit', 'implementation', 'variant',
                'seeds', 'corpus_sha256', 'replicate', 'random_seed', 'timeout_ms',
                'memory_mb', 'cpu', 'seconds', 'snapshot', 'image_sha256', 'kernel',
                'nodrop_sha256', 'environment', 'output', 'guest_root', 'disk_reserve_mb')
    if any(k not in c for k in required):
        raise ValueError('missing required fields')
    if not re.fullmatch(r'[a-zA-Z0-9_-]+', c['id']):
        raise ValueError('invalid experiment id')
    approval = c.get('duration_approval')
    if approval is not None and approval not in APPROVED_DURATIONS:
        raise ValueError('unknown duration approval')
    max_seconds = APPROVED_DURATIONS.get(approval, MAX_SECONDS)
    for key, lower, upper in [('seconds', 1, max_seconds), ('timeout_ms', 1, 10000),
                              ('cpu', 0, 1023), ('replicate', 1, 1000), ('disk_reserve_mb', 256, 102400)]:
        if type(c[key]) is not int or not lower <= c[key] <= upper:
            raise ValueError('invalid ' + key)
    if c['memory_mb'] is not None and (type(c['memory_mb']) is not int or c['memory_mb'] < 1):
        raise ValueError('invalid target memory limit')
    if c['implementation'] not in IMPLEMENTATIONS:
        raise ValueError('unknown implementation')
    if (c['implementation'] == 'AFL++QEMU') != (c['variant'] == 'qemu'):
        raise ValueError('variant qemu belongs to implementation AFL++QEMU only')
    if c['implementation'] == 'AFL++QEMU':
        if c['fuzzer_commit'] != AFLPP_410C_COMMIT:
            raise ValueError('AFL++QEMU must be vanilla AFL++ 4.10c (commit %s)' % AFLPP_410C_COMMIT)
        if not re.fullmatch('[0-9a-f]{64}', str(c.get('qemu_trace_sha256'))):
            raise ValueError('AFL++QEMU needs qemu_trace_sha256')
        if Path(c['target']).name == 'toTest':
            raise ValueError('AFL++QEMU target must not be named toTest (NoDrop would trace it)')
    elif Path(c['target']).name != 'toTest':
        raise ValueError('SPC targets must be named toTest so NoDrop traces them')
    if c['variant'] != 'qemu' and c['variant'] not in VARIANTS:
        raise ValueError('unknown variant: only integrated and validated ablations are accepted')
    if c['variant'] not in ('original', 'qemu'):
        if c.get('fuzzer_provenance') != 'rebuilt-from-archived-source' or c.get('variant_defines') != VARIANTS[c['variant']]:
            raise ValueError('ablation variant needs fuzzer_provenance=rebuilt-from-archived-source and its exact variant_defines')
    if c['random_seed'] is not None:
        raise ValueError('random-seed control not verified for this checkout')
    if not isinstance(c['argv'], list) or c['argv'].count('@@') != 1:
        raise ValueError('only reviewed local file delivery is supported')
    for arg in c['argv']:
        if not isinstance(arg, str) or '\x00' in arg or '://' in arg or arg.startswith(('/', '\\')) or '..' in arg.split('/'):
            raise ValueError('unsafe target argument')
    if c['environment'] != {'AFL_SKIP_BIN_CHECK': '1'}:
        raise ValueError('environment must match the reviewed baseline')
    sampler = c.get('sampler')
    if sampler is not None:
        if not isinstance(sampler, dict) or sorted(sampler) != sorted(SAMPLER_KEYS):
            raise ValueError('sampler needs exactly ' + str(SAMPLER_KEYS))
        if not Path(sampler['library']).is_absolute():
            raise ValueError('sampler library must be absolute')
        contained(sampler['library'], c['guest_root'])
        if not re.fullmatch('[0-9a-f]{64}', str(sampler['sha256'])):
            raise ValueError('sampler needs its sha256')
        for key, upper in (('every', 10 ** 6), ('max_mb', 4096)):
            if type(sampler[key]) is not int or not 1 <= sampler[key] <= upper:
                raise ValueError('invalid sampler ' + key)
    if c.get('map_size') is not None:
        if c['implementation'] != 'AFL++QEMU' or c['map_size'] not in ALLOWED_MAP_SIZES:
            raise ValueError('map_size is only for the AFL++QEMU baseline, value in ' + str(ALLOWED_MAP_SIZES))
    if not Path(c['guest_root']).is_absolute() or Path(c['guest_root']) == Path('/'):
        raise ValueError('invalid guest root')
    for key in ('target', 'fuzzer', 'seeds', 'output'):
        if not Path(c[key]).is_absolute():
            raise ValueError(key + ' must be absolute')
        contained(c[key], c['guest_root'])
    return c


def stats(path):
    result = {}
    for line in Path(path).read_text(errors='replace').splitlines():
        key, sep, value = line.partition(':')
        if sep:
            result[key.strip()] = value.strip()
    return result


def fuzzer_identity_errors(c):
    """A Git build needs a full SHA. An archived VM binary has no Git revision: it must say so
    explicitly (fuzzer_commit null + fuzzer_provenance) and stays identified by fuzzer_sha256 and image_sha256.
    A rebuild from the archived source tree is a different binary and must say so."""
    if c['fuzzer_commit'] is None:
        if c.get('fuzzer_provenance') in PROVENANCE_VALUES:
            return []
        return ['unresolved identity: fuzzer_commit null without a fuzzer_provenance in ' + str(PROVENANCE_VALUES)]
    if isinstance(c['fuzzer_commit'], str) and re.fullmatch('[0-9a-f]{40}', c['fuzzer_commit']):
        return []
    return ['unresolved identity: fuzzer_commit']


def variant_errors(c):
    """Tie the variant label to the binary: <guest_root>/bin/variants.txt has lines id|defines|sha256 written by the build."""
    if c['variant'] == 'qemu':
        trace = Path(c['fuzzer']).parent / 'afl-qemu-trace'
        if not trace.is_file():
            return ['afl-qemu-trace missing beside the fuzzer']
        return [] if digest(trace) == c['qemu_trace_sha256'] else ['afl-qemu-trace hash mismatch']
    if c['variant'] == 'original' and c.get('fuzzer_provenance') != 'rebuilt-from-archived-source':
        return []
    wanted = 'base' if c['variant'] == 'original' else c['variant']
    table = read_text(Path(c['guest_root']) / 'bin' / 'variants.txt')
    if table is None:
        return ['variant table bin/variants.txt missing']
    for line in table.splitlines():
        parts = line.split('|')
        if len(parts) == 3 and parts[0] == wanted:
            if parts[1] != VARIANTS[c['variant']]:
                return ['variants.txt defines for %s differ from the runner table' % wanted]
            if parts[2] != c['fuzzer_sha256']:
                return ['fuzzer_sha256 does not match the binary built for variant ' + wanted]
            return []
    return ['variant ' + wanted + ' not found in bin/variants.txt']


def attested_keys(c):
    """The guest attestation describes the SPC fuzzer; the AFL++QEMU baseline is identified by its pinned commit and hashes instead."""
    keys = ('snapshot', 'image_sha256', 'kernel', 'nodrop_sha256')
    return keys if c['implementation'] == 'AFL++QEMU' else keys + ('fuzzer_commit',)


def preflight(c):
    errors = []
    def check(ok, message):
        if not ok:
            errors.append(message)
    check(platform.machine() == 'x86_64', 'require x86-64 guest')
    check(os.geteuid() != 0, 'run fuzzer unprivileged')
    check(platform.release() == c['kernel'], 'guest kernel does not match configuration')
    virt = subprocess.run(['systemd-detect-virt', '--vm'], stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout.decode().strip() if shutil.which('systemd-detect-virt') else ''
    check(virt in ('oracle', 'kvm', 'qemu', 'vmware'), 'no supported VM detected; containers refused')
    check(Path('/sys/module/nodrop').is_dir(), 'NoDrop is not loaded')
    check(c['cpu'] in os.sched_getaffinity(0), 'configured CPU unavailable')
    check(shutil.which('taskset'), 'taskset missing')
    root = Path(c['guest_root'])
    check(root.is_dir(), 'reviewed guest root missing')
    check(root.resolve() == ROOT, 'run from the workspace installed inside the reviewed guest root')
    if root.is_dir():
        check(shutil.disk_usage(str(root)).free >= c['disk_reserve_mb'] * 1024**2, 'disk reserve unavailable')
    attestation = root / 'environment/guest/local.json'
    try:
        a = json.loads(attestation.read_text())
        check(a['machine_id'] == Path('/etc/machine-id').read_text().strip(), 'guest identity mismatch')
        for key in attested_keys(c):
            check(a[key] == c[key] and 'REPLACE' not in str(a[key]), 'unverified guest attestation: ' + key)
        for key in ('network_isolated', 'no_writable_shares', 'snapshot_exists', 'commands_reviewed', 'target_license_permits_testing'):
            check(a.get(key) is True, 'operator review required: ' + key)
        check(digest(a['nodrop_module_file']) == c['nodrop_sha256'], 'NoDrop module file hash mismatch')
    except (OSError, KeyError, ValueError) as exc:
        errors.append('guest attestation unavailable/invalid: ' + str(exc))
    if c.get('sampler'):
        library = Path(c['sampler']['library'])
        check(library.is_file() and digest(library) == c['sampler']['sha256'], 'sampler library missing or hash mismatch')
    for name in ('target', 'fuzzer'):
        p = Path(c[name])
        check(p.is_file() and os.access(str(p), os.X_OK), name + ' missing/not executable')
        if p.is_file():
            check(digest(p) == c[name + '_sha256'], name + ' hash mismatch')
    for key, length in [('target_sha256', 64), ('fuzzer_sha256', 64), ('corpus_sha256', 64),
                        ('image_sha256', 64), ('nodrop_sha256', 64)]:
        check(bool(re.fullmatch('[0-9a-f]{' + str(length) + '}', c[key])), 'unresolved identity: ' + key)
    errors.extend(fuzzer_identity_errors(c))
    errors.extend(variant_errors(c))
    try:
        check(corpus_digest(c['seeds']) == c['corpus_sha256'], 'seed corpus hash mismatch')
    except (OSError, ValueError) as exc:
        errors.append('invalid corpus: ' + str(exc))
    check(not Path(c['output']).exists(), 'output already exists; choose a new ID/directory')
    return errors


def command(c):
    mode = ['-Q'] if c['implementation'] == 'AFL++QEMU' else []
    return ['taskset', '-c', str(c['cpu']), c['fuzzer']] + mode + ['-t', str(c['timeout_ms']),
            '-m', 'none' if c['memory_mb'] is None else str(c['memory_mb']),
            '-V', str(c['seconds']),
            '-i', c['seeds'], '-o', str(Path(c['output']) / 'afl'), '--', c['target']] + c['argv']


def run_environment(c, output):
    env = {'PATH': '/usr/bin:/bin', 'HOME': str(output), 'LANG': 'C', **c['environment']}
    if c.get('sampler'):
        env.update(AFL_CUSTOM_MUTATOR_LIBRARY=c['sampler']['library'], SPFUZZ_SAMPLE_DIR=str(Path(output) / 'samples'),
                   SPFUZZ_SAMPLE_EVERY=str(c['sampler']['every']), SPFUZZ_SAMPLE_MAX_MB=str(c['sampler']['max_mb']))
    if c.get('map_size'):
        env['AFL_MAP_SIZE'] = str(c['map_size'])
    return env


def read_text(path):
    try:
        return Path(path).read_text().strip()
    except (OSError, ValueError):
        return None


def environment_facts():
    cpu = None
    for line in (read_text('/proc/cpuinfo') or '').splitlines():
        if line.startswith('model name'):
            cpu = line.split(':', 1)[1].strip()
            break
    mem = {}
    for line in (read_text('/proc/meminfo') or '').splitlines():
        key, sep, value = line.partition(':')
        if sep and key in ('MemTotal', 'MemAvailable', 'SwapTotal', 'SwapFree'):
            mem[key] = value.strip()
    return {'cpu_model': cpu, 'cpus_online': os.cpu_count(), 'meminfo': mem, 'loadavg': read_text('/proc/loadavg'),
            'uptime': read_text('/proc/uptime'), 'core_pattern': read_text('/proc/sys/kernel/core_pattern'),
            'nodrop_srcversion': read_text('/sys/module/nodrop/srcversion'),
            'nodrop_refcnt': read_text('/sys/module/nodrop/refcnt'),
            'clocksource': read_text('/sys/devices/system/clocksource/clocksource0/current_clocksource'),
            'cpu_governor': read_text('/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor'),
            'clk_tck': os.sysconf('SC_CLK_TCK'), 'page_size': os.sysconf('SC_PAGE_SIZE')}


def mem_available_kb():
    for line in (read_text('/proc/meminfo') or '').splitlines():
        if line.startswith('MemAvailable:'):
            return int(line.split()[1])
    return None


def sample_tree(root):
    """CPU ticks and resident pages for the fuzzer process and all its descendants (forkserver, target).
    The forkserver calls setsid(), so a session filter would miss it. reaped_children_ticks is CPU already
    consumed by children that exited and were waited for (per-execution targets); it is not double counted."""
    table = {}
    for stat in Path('/proc').glob('[0-9]*/stat'):
        try:
            text = stat.read_text()
            f = text[text.rindex(')') + 2:].split()
            table[int(stat.parent.name)] = (int(f[1]), int(f[11]) + int(f[12]), int(f[13]) + int(f[14]), int(f[21]))
        except (OSError, ValueError, IndexError):
            continue
    members = {root}
    grew = True
    while grew:
        grew = False
        for pid, row in table.items():
            if row[0] in members and pid not in members:
                members.add(pid)
                grew = True
    root_row = table.get(root, (0, 0, 0, 0))
    others = [table[pid] for pid in members if pid != root and pid in table]
    return {'root_self_ticks': root_row[1], 'root_rss_pages': root_row[3],
            'descendants': len(others), 'descendant_self_ticks': sum(r[1] for r in others),
            'descendant_rss_pages': sum(r[3] for r in others),
            'reaped_children_ticks': sum(table[pid][2] for pid in members if pid in table)}


def save_dmesg(path):
    try:
        out = subprocess.run(['dmesg'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        out = b'dmesg unavailable\n'
    Path(path).write_bytes(out[-200000:])


class Console(threading.Thread):
    def __init__(self, stream, path, tail_path):
        super().__init__(daemon=True)
        self.stream, self.path, self.tail_path = stream, Path(path), Path(tail_path)
        self.total = 0
        self.tail = bytearray()

    def run(self):
        with self.path.open('xb') as out:
            while True:
                block = self.stream.read1(65536)
                if not block:
                    break
                if self.total < CONSOLE_CAP:
                    out.write(block[:CONSOLE_CAP - self.total])
                self.total += len(block)
                self.tail += block
                if len(self.tail) > 2 * TAIL_BYTES:
                    del self.tail[:-TAIL_BYTES]
        self.tail_path.write_bytes(bytes(self.tail[-TAIL_BYTES:]))


def request_stop(_signum, _frame):
    raise KeyboardInterrupt()


def run(c):
    output = Path(c['output'])
    output.mkdir(parents=True, exist_ok=False)
    (output / 'logs').mkdir()
    manifest = {'status': 'PREPARED BUT UNTESTED', 'config': c, 'argv': command(c),
                'started_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
                'kernel': platform.release(), 'metrics_scope': 'fuzzer_stats; no independent coverage',
                'tooling_sha256': digest(__file__), 'host_facts_start': environment_facts()}
    manifest_path = output / 'manifest.json'
    manifest_path.write_text(json.dumps(manifest, indent=2) + '\n')
    save_dmesg(output / 'logs' / 'dmesg-before.txt')
    if c.get('sampler'):
        (output / 'samples').mkdir()
    env = run_environment(c, output)
    manifest['run_environment'] = env
    manifest_path.write_text(json.dumps(manifest, indent=2) + '\n')
    start = time.monotonic()
    process = None
    console = None
    try:
        with (output / 'metrics.jsonl').open('x') as metrics, (output / 'resources.jsonl').open('x') as resources:
            process = subprocess.Popen(command(c), cwd=str(output), env=env, stdout=subprocess.PIPE,
                                       stderr=subprocess.STDOUT, start_new_session=True)
            console = Console(process.stdout, output / 'console.log', output / 'console-tail.log')
            console.start()
            deadline = c['seconds'] + GRACE_S
            while process.poll() is None and time.monotonic() - start < deadline:
                if shutil.disk_usage(str(output)).free < c['disk_reserve_mb'] * 1024**2:
                    raise RuntimeError('disk reserve reached')
                for path in (output / 'afl').glob('**/fuzzer_stats'):
                    metrics.write(json.dumps({'elapsed_s': time.monotonic() - start,
                                              'source': str(path.relative_to(output)), 'stats': stats(path)}) + '\n')
                    metrics.flush()
                resources.write(json.dumps({'elapsed_s': time.monotonic() - start,
                                            'mem_available_kb': mem_available_kb(),
                                            'loadavg': read_text('/proc/loadavg'),
                                            'disk_free_mb': shutil.disk_usage(str(output)).free // 1024**2,
                                            **sample_tree(process.pid)}) + '\n')
                resources.flush()
                time.sleep(min(1, max(0.01, deadline - (time.monotonic() - start))))
            manifest['termination'] = 'natural' if process.poll() is not None else 'fallback-sigkill'
    except BaseException as exc:
        manifest['error'] = str(exc)
        raise
    finally:
        if process is not None:
            if process.poll() is None:
                manifest.setdefault('termination', 'interrupted-sigkill')
                manifest['final_stats_flushed'] = False
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            process.wait()
            # A forked descendant may outlive the parent.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            manifest['exit_code'] = process.returncode
        if console is not None:
            console.join(timeout=10)
            process.stdout.close()
            manifest['console_bytes_total'] = console.total
            manifest['console_cap_bytes'] = CONSOLE_CAP
        manifest['elapsed_s'] = time.monotonic() - start
        manifest['host_facts_end'] = environment_facts()
        save_dmesg(output / 'logs' / 'dmesg-after.txt')
        expected_codes = (0, -signal.SIGKILL) if manifest.get('termination') == 'fallback-sigkill' else (0,)
        manifest['status'] = 'BLOCKED' if manifest.get('error') or manifest.get('exit_code', 1) not in expected_codes else 'PREPARED BUT UNTESTED'
        manifest['interpretation'] = 'Execution alone is not feedback validation. Complete the reproduction gate.'
        manifest_path.write_text(json.dumps(manifest, indent=2) + '\n')
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('config')
    parser.add_argument('--dry-run', action='store_true')
    args = parser.parse_args()
    c = validate(json.loads(Path(args.config).read_text()))
    errors = preflight(c)
    report = {'status': 'BLOCKED' if errors else 'PREPARED BUT UNTESTED', 'blockers': errors,
              'argv': command(c), 'fuzzing_executed': False,
              'fuzzer_cpu_hours_budget_excluding_shutdown': c['seconds'] / 3600.0}
    print(json.dumps(report, indent=2))
    if errors:
        return 2
    if not args.dry_run:
        previous = signal.signal(signal.SIGTERM, request_stop)
        try:
            result = run(c)
        finally:
            signal.signal(signal.SIGTERM, previous)
        return int(result['status'] == 'BLOCKED')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
