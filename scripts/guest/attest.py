#!/usr/bin/env python3
"""Run INSIDE the guest. Computes identities, asks the operator to confirm review flags, writes local.json + smoke config."""
import importlib.util
import json
import os
import platform
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SNAPSHOT = '24dfbee5-c744-418e-8fd9-090754f6bd03'
IMAGE = '00180b8f4fe9718f6085f66216f2654f0c5a0c0773bb17721366e01f7db7a175'
TARGET_EXPECTED = '19f5576c5db2c08345f25c996bcf3489cc7c67a59854eda4d9fc6b9bcd084533'

spec = importlib.util.spec_from_file_location('runner', str(ROOT / 'scripts/experiments/run.py'))
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)

module = ROOT / 'src/NoDrop/build/nodrop.ko'
fuzzer = ROOT / 'src/SPFuzz++/afl-fuzz'
target = ROOT / 'targets/readelf/toTest'
seeds = ROOT / 'targets/readelf/seeds'
facts = {
    'kernel': platform.release(),
    'nodrop_sha256': runner.digest(module),
    'fuzzer_sha256': runner.digest(fuzzer),
    'target_sha256': runner.digest(target),
    'corpus_sha256': runner.corpus_digest(seeds),
}
for key, value in sorted(facts.items()):
    print(key, value)
print('nodrop loaded:', Path('/sys/module/nodrop').is_dir())
print('core_pattern:', Path('/proc/sys/kernel/core_pattern').read_text().strip())
if facts['target_sha256'] != TARGET_EXPECTED:
    raise SystemExit('target hash differs from the recorded GitHub copy; stop')

questions = [
    ('network_isolated', 'Host verified: all 8 VM NICs disabled?'),
    ('no_writable_shares', 'Host verified: no shared folders, clipboard or drag-and-drop?'),
    ('snapshot_exists', 'Host snapshot ' + SNAPSHOT + ' exists?'),
    ('commands_reviewed', 'You reviewed run.py, this script and the printed fuzzer command?'),
    ('target_license_permits_testing', 'GNU readelf (binutils, GPL) may be tested locally?'),
]
flags = {}
for key, text in questions:
    flags[key] = input(text + ' type yes: ').strip() == 'yes'

attestation = {
    'machine_id': Path('/etc/machine-id').read_text().strip(),
    'snapshot': SNAPSHOT,
    'image_sha256': IMAGE,
    'kernel': facts['kernel'],
    'nodrop_sha256': facts['nodrop_sha256'],
    'nodrop_module_file': str(module),
    'fuzzer_commit': None,
}
attestation.update(flags)
config = {
    'id': 'readelf-original-smoke-r1',
    'question': 'Does the archived original SPFuzz++ execute and produce usable SPC feedback?',
    'benchmark': 'readelf',
    'implementation': 'SPFuzz++',
    'variant': 'original',
    'guest_root': str(ROOT),
    'target': str(target),
    'target_sha256': facts['target_sha256'],
    'argv': ['-a', '@@'],
    'fuzzer': str(fuzzer),
    'fuzzer_sha256': facts['fuzzer_sha256'],
    'fuzzer_commit': None,
    'fuzzer_provenance': 'archived-vm-binary',
    'seeds': str(seeds),
    'corpus_sha256': facts['corpus_sha256'],
    'replicate': 1,
    'random_seed': None,
    'timeout_ms': 1000,
    'memory_mb': None,
    'cpu': 0,
    'seconds': 60,
    'disk_reserve_mb': 1024,
    'snapshot': SNAPSHOT,
    'image_sha256': IMAGE,
    'kernel': facts['kernel'],
    'nodrop_sha256': facts['nodrop_sha256'],
    'environment': {'AFL_SKIP_BIN_CHECK': '1'},
    'output': str(ROOT / 'results/raw/readelf-original-smoke-r1'),
}
(ROOT / 'environment/guest').mkdir(parents=True, exist_ok=True)
(ROOT / 'configs').mkdir(exist_ok=True)
with (ROOT / 'environment/guest/local.json').open('x') as stream:
    json.dump(attestation, stream, indent=2)
os.chmod(str(ROOT / 'environment/guest/local.json'), 0o600)
with (ROOT / 'configs/readelf-original-smoke-r1.json').open('x') as stream:
    json.dump(config, stream, indent=2)
print('written; flags:', flags)
print('command:', ' '.join(runner.command(config)))
