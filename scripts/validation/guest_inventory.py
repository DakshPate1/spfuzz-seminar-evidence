#!/usr/bin/env python3
"""Read-only guest inventory. Refuses bare metal and containers."""
import argparse
import datetime
import json
from pathlib import Path
import platform
import shutil
import subprocess


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    if not shutil.which('systemd-detect-virt'):
        raise SystemExit('BLOCKED: cannot identify guest')
    virt = subprocess.run(['systemd-detect-virt', '--vm'], stdout=subprocess.PIPE).stdout.decode().strip()
    if virt not in ('oracle', 'kvm', 'qemu', 'vmware'):
        raise SystemExit('BLOCKED: require an isolated reviewed VM')
    commands = [['uname', '-a'], ['cat', '/etc/os-release'], ['gcc', '--version'],
                ['make', '--version'], ['cmake', '--version'], ['lsmod'],
                ['readlink', '-f', '/lib/modules/' + platform.release() + '/build']]
    report = {'utc': datetime.datetime.now(datetime.timezone.utc).isoformat(), 'virtualization': virt,
              'kernel': platform.release(), 'commands': [], 'nodrop_loaded': Path('/sys/module/nodrop').is_dir()}
    for cmd in commands:
        try:
            r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=10)
            report['commands'].append({'argv': cmd, 'returncode': r.returncode, 'stdout': r.stdout, 'stderr': r.stderr})
        except (OSError, subprocess.TimeoutExpired) as exc:
            report['commands'].append({'argv': cmd, 'error': str(exc)})
    with a.output.open('x') as stream:
        json.dump(report, stream, indent=2)
    print(a.output)


if __name__ == '__main__':
    main()
