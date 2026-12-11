#!/usr/bin/env python3
"""Prepare the isolated baseline VM from a normal host terminal. Never boots it."""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[2]
NAME = 'SPFuzz-Seminar'
ORIGINAL = ROOT / 'artifacts/downloads/zenodo-15209966/artifacts.vdi'
ORIGINAL_SHA256 = '00180b8f4fe9718f6085f66216f2654f0c5a0c0773bb17721366e01f7db7a175'
BASE = ROOT / 'environment/vms'
MACHINE = BASE / NAME
WORKING = MACHINE / 'working.vdi'


def plan():
    configure = ['VBoxManage', 'modifyvm', NAME, '--memory', '4096', '--cpus', '2',
                 '--ioapic', 'on', '--firmware', 'bios', '--boot1', 'disk',
                 '--boot2', 'none', '--boot3', 'none', '--boot4', 'none',
                 '--graphicscontroller', 'vmsvga', '--vram', '16', '--accelerate-3d', 'off',
                 '--clipboard-mode', 'disabled', '--clipboard-file-transfers', 'disabled',
                 '--drag-and-drop', 'disabled', '--usb-ohci', 'off', '--usb-ehci', 'off',
                 '--usb-xhci', 'off', '--audio-enabled', 'off', '--vrde', 'off']
    for slot in range(1, 9):
        configure += ['--nic' + str(slot), 'none']
    return [
        ['VBoxManage', 'createvm', '--name', NAME, '--platform-architecture', 'x86',
         '--ostype', 'Ubuntu_64', '--basefolder', str(BASE), '--register'],
        configure,
        ['VBoxManage', 'clonemedium', str(ORIGINAL), str(WORKING), '--format', 'VDI'],
        ['VBoxManage', 'storagectl', NAME, '--name', 'SATA', '--add', 'sata', '--controller', 'IntelAhci'],
        ['VBoxManage', 'storageattach', NAME, '--storagectl', 'SATA', '--port', '0', '--device', '0',
         '--type', 'hdd', '--medium', str(WORKING)],
    ]


def sha256(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(4 << 20), b''):
            digest.update(block)
    return digest.hexdigest()


def settings(text):
    result = {}
    for line in text.splitlines():
        key, sep, value = line.partition('=')
        if sep:
            result[key] = value.strip('"')
    return result


def verify(text):
    values = settings(text)
    expected = {'memory': '4096', 'cpus': '2', 'VMState': 'poweroff',
                'clipboard': 'disabled', 'draganddrop': 'disabled', 'vrde': 'off',
                'usb': 'off', 'ehci': 'off', 'xhci': 'off'}
    expected.update({'nic' + str(slot): 'none' for slot in range(1, 9)})
    failures = [key for key, value in expected.items() if values.get(key) != value]
    if any('SharedFolder' in key for key in values):
        failures.append('shared folders present')
    if failures:
        raise ValueError('VM isolation/settings verification failed: ' + ', '.join(failures))
    return values


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--apply', action='store_true', help='create VM and snapshot from a normal host terminal')
    mode.add_argument('--dry-run', action='store_true', help='print argv only (default)')
    args = parser.parse_args()
    print(json.dumps({'vm': NAME, 'status': 'PREPARED BUT UNTESTED', 'commands': plan(),
                      'snapshot': 'clean-before-execution', 'boots_guest': False}, indent=2))
    if not args.apply:
        return 0
    if os.geteuid() == 0:
        raise SystemExit('Run as your ordinary user; no sudo is required.')
    if not Path('/dev/vboxdrv').exists() or not shutil.which('VBoxManage'):
        raise SystemExit('BLOCKED: run from a host terminal with working VirtualBox driver access.')
    if MACHINE.exists():
        raise SystemExit('Refusing to overwrite VM directory. Preserve prior setup logs and inspect the existing VM.')
    if not ORIGINAL.is_file() or sha256(ORIGINAL) != ORIGINAL_SHA256:
        raise SystemExit('Original disk identity mismatch; refusing to proceed.')
    if shutil.disk_usage(str(ROOT)).free < 16 * 1024**3:
        raise SystemExit('Require 16 GiB free for working disk and snapshot headroom.')
    memory = {}
    for line in Path('/proc/meminfo').read_text().splitlines():
        key, _, value = line.partition(':')
        memory[key] = value.strip().split()[0]
    if int(memory['MemAvailable']) < 6 * 1024**2:
        raise SystemExit('Require 6 GiB available RAM for a 4 GiB VM plus host headroom.')
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    log_dir = ROOT / 'environment/host' / ('vm-setup-' + stamp)
    log_dir.mkdir()
    report = {'utc': stamp, 'status': 'PREPARED BUT UNTESTED', 'commands': [],
              'original_sha256': ORIGINAL_SHA256, 'guest_booted': False}

    def execute(argv, timeout=30):
        entry = {'argv': argv}
        report['commands'].append(entry)
        try:
            process = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     universal_newlines=True, timeout=timeout)
            entry.update(returncode=process.returncode, stdout=process.stdout, stderr=process.stderr)
        except subprocess.TimeoutExpired as exc:
            entry['error'] = 'timeout'
            entry['stdout'] = (exc.stdout or b'').decode(errors='replace') if isinstance(exc.stdout, bytes) else exc.stdout
            entry['stderr'] = (exc.stderr or b'').decode(errors='replace') if isinstance(exc.stderr, bytes) else exc.stderr
            raise
        if process.returncode:
            raise RuntimeError('VBoxManage failed; see ' + str(log_dir / 'setup.json'))
        return process.stdout

    try:
        execute(['VBoxManage', '--version'])
        host = execute(['VBoxManage', 'list', 'hostinfo'])
        if 'kernel module is not loaded' in host:
            raise RuntimeError('Host driver unavailable')
        existing = execute(['VBoxManage', 'list', 'vms'])
        if any(line.startswith('"' + NAME + '" ') for line in existing.splitlines()):
            raise ValueError('A VM with this name already exists; refusing to change it.')
        BASE.mkdir(parents=True, exist_ok=True)
        for argv in plan():
            execute(argv, 300 if argv[1] == 'clonemedium' else 30)
        before = execute(['VBoxManage', 'showvminfo', NAME, '--machinereadable'])
        report['vm_identity'] = verify(before)
        execute(['VBoxManage', 'snapshot', NAME, 'take', 'clean-before-execution',
                 '--description', 'Before guest boot or research execution; isolated working clone.'])
        report['snapshots'] = execute(['VBoxManage', 'snapshot', NAME, 'list', '--machinereadable'])
        if 'clean-before-execution' not in report['snapshots']:
            raise ValueError('Snapshot not confirmed')
        if sha256(ORIGINAL) != ORIGINAL_SHA256:
            raise ValueError('Original image changed unexpectedly')
        report['status'] = 'VERIFIED'
        print('VM configured and clean snapshot confirmed. Guest remains powered off.')
        print('Next: VBoxManage startvm ' + NAME + ' --type gui')
    except BaseException as exc:
        report['status'] = 'BLOCKED'
        report['error'] = str(exc)
        raise
    finally:
        (log_dir / 'setup.json').write_text(json.dumps(report, indent=2) + '\n')
        print('Setup log: ' + str(log_dir / 'setup.json'))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
