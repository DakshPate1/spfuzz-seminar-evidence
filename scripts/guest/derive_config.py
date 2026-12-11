#!/usr/bin/env python3
"""Run INSIDE the guest. Derive a new run config from a base config; only the listed fields change."""
import argparse
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('runner', str(ROOT / 'scripts/experiments/run.py'))
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)

parser = argparse.ArgumentParser()
parser.add_argument('base')
parser.add_argument('new_id')
parser.add_argument('--target')
parser.add_argument('--question')
parser.add_argument('--replicate', type=int)
parser.add_argument('--fuzzer')
parser.add_argument('--provenance')
parser.add_argument('--seconds', type=int)
parser.add_argument('--variant')
parser.add_argument('--benchmark')
parser.add_argument('--seeds')
parser.add_argument('--argv', nargs='+')
# v5 (2026-11-21): AFL++QEMU baseline and approved durations
parser.add_argument('--implementation')
parser.add_argument('--fuzzer-commit')
parser.add_argument('--duration-approval')
parser.add_argument('--argv-json', help='target argv as a JSON list (arguments starting with - cannot go through --argv)')
# v6 (2026-11-22): executed-input sampler and AFL_MAP_SIZE for the AFL++QEMU baseline
parser.add_argument('--sampler', help='absolute path of exec_sampler.so')
parser.add_argument('--sample-every', type=int)
parser.add_argument('--sample-max-mb', type=int)
parser.add_argument('--map-size', type=int)
args = parser.parse_args()

config = json.loads(Path(args.base).read_text())
changed = {}
config['id'] = args.new_id
config['output'] = str(ROOT / 'results/raw' / args.new_id)
changed['id'] = args.new_id
if args.target:
    config['target'] = args.target
    config['target_sha256'] = runner.digest(args.target)
    changed['target'] = args.target
if args.variant:
    if args.variant not in runner.VARIANTS:
        raise SystemExit('unknown variant ' + args.variant)
    binary = ROOT / 'bin' / ('afl-fuzz-' + ('base' if args.variant == 'original' else args.variant))
    config['variant'] = args.variant
    config['variant_defines'] = runner.VARIANTS[args.variant]
    config['fuzzer'] = str(binary)
    config['fuzzer_sha256'] = runner.digest(binary)
    config['fuzzer_commit'] = None
    config['fuzzer_provenance'] = 'rebuilt-from-archived-source'
    changed.update(variant=args.variant, fuzzer=str(binary))
if args.fuzzer:
    config['fuzzer'] = args.fuzzer
    config['fuzzer_sha256'] = runner.digest(args.fuzzer)
    config['fuzzer_commit'] = None
    changed['fuzzer'] = args.fuzzer
if args.implementation == 'AFL++QEMU':
    if not args.fuzzer or not args.fuzzer_commit:
        raise SystemExit('AFL++QEMU needs --fuzzer and --fuzzer-commit')
    config['implementation'] = 'AFL++QEMU'
    config['variant'] = 'qemu'
    config.pop('variant_defines', None)
    config['fuzzer_commit'] = args.fuzzer_commit
    config['fuzzer_provenance'] = 'built-in-guest-from-upstream-tag'
    config['qemu_trace_sha256'] = runner.digest(Path(args.fuzzer).parent / 'afl-qemu-trace')
    changed.update(implementation='AFL++QEMU', fuzzer_commit=args.fuzzer_commit)
elif args.implementation:
    raise SystemExit('only --implementation AFL++QEMU is supported here')
if args.duration_approval:
    config['duration_approval'] = args.duration_approval
    changed['duration_approval'] = args.duration_approval
if args.provenance:
    config['fuzzer_provenance'] = args.provenance
    changed['fuzzer_provenance'] = args.provenance
if args.seconds:
    config['seconds'] = args.seconds
    changed['seconds'] = args.seconds
if args.benchmark:
    config['benchmark'] = args.benchmark
    changed['benchmark'] = args.benchmark
if args.seeds:
    config['seeds'] = args.seeds
    config['corpus_sha256'] = runner.corpus_digest(args.seeds)
    changed['seeds'] = args.seeds
if args.argv_json:
    args.argv = json.loads(args.argv_json)
if args.argv:
    config['argv'] = args.argv
    changed['argv'] = args.argv
if args.question:
    config['question'] = args.question
    changed['question'] = args.question
if args.replicate:
    config['replicate'] = args.replicate
    changed['replicate'] = args.replicate
if args.sampler:
    if not args.sample_every or not args.sample_max_mb:
        raise SystemExit('--sampler needs --sample-every and --sample-max-mb')
    config['sampler'] = {'library': args.sampler, 'sha256': runner.digest(args.sampler),
                         'every': args.sample_every, 'max_mb': args.sample_max_mb}
    changed['sampler'] = config['sampler']
if args.map_size:
    config['map_size'] = args.map_size
    changed['map_size'] = args.map_size
runner.validate(config)
path = ROOT / 'configs' / (args.new_id + '.json')
with path.open('x') as stream:
    json.dump(config, stream, indent=2)
print('written', path)
print('changed fields vs base:', changed)
base = json.loads(Path(args.base).read_text())
print('all differing keys:', sorted(k for k in config if config[k] != base.get(k)))
