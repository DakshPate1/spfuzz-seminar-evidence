#!/usr/bin/env python3
"""Bounded official-source acquisition; never downloads VM payloads or executes code."""
import datetime
import hashlib
import json
from pathlib import Path
import shutil
import urllib.request

ROOT = Path(__file__).resolve().parents[2]


def fetch(url, destination, limit):
    if destination.exists():
        raise ValueError('refusing to overwrite ' + str(destination))
    if shutil.disk_usage(str(ROOT)).free < limit * 2:
        raise ValueError('insufficient disk reserve')
    request = urllib.request.Request(url, headers={'User-Agent': 'SPFuzz-seminar-reproduction/1'})
    with urllib.request.urlopen(request, timeout=20) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError('download exceeds cap')
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open('xb') as output:
        output.write(data)
    return {'url': url, 'path': str(destination.relative_to(ROOT)),
            'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}


def main():
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    output = ROOT / 'artifacts/manifests' / ('acquisition-' + stamp + '.json')
    records = []
    tasks = [
        ('https://www.usenix.org/system/files/usenixsecurity25-xiao-jifan.pdf', 'sources/paper/paper.pdf', 16 << 20),
        ('https://www.usenix.org/system/files/usenixsecurity25-appendix-xiao-jifan.pdf', 'sources/paper/appendix.pdf', 4 << 20),
        ('https://zenodo.org/api/records/15209966', 'artifacts/manifests/zenodo-15209966.json', 2 << 20),
        ('https://api.github.com/repos/Nova-xiao/SPFuzz/commits/main', 'artifacts/manifests/github-head.json', 2 << 20),
    ]
    for url, path, cap in tasks:
        try:
            records.append(dict(fetch(url, ROOT / path, cap), status='VERIFIED', retrieved_utc=stamp))
        except Exception as exc:
            records.append({'url': url, 'status': 'BLOCKED', 'error': str(exc), 'attempted_utc': stamp})
    head = ROOT / 'artifacts/manifests/github-head.json'
    if head.exists():
        try:
            sha = json.loads(head.read_text())['sha']
            if len(sha) != 40 or any(c not in '0123456789abcdef' for c in sha):
                raise ValueError('invalid commit SHA')
            url = 'https://api.github.com/repos/Nova-xiao/SPFuzz/tarball/' + sha
            records.append(dict(fetch(url, ROOT / 'sources/upstream' / (sha + '.tar.gz'), 64 << 20),
                                commit=sha, status='VERIFIED', retrieved_utc=stamp, license=None))
        except Exception as exc:
            records.append({'status': 'BLOCKED', 'error': str(exc), 'phase': 'source archive'})
    output.write_text(json.dumps(records, indent=2) + '\n')
    print(output)
    return int(any(r.get('status') == 'BLOCKED' for r in records))


if __name__ == '__main__':
    raise SystemExit(main())
