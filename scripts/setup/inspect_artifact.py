#!/usr/bin/env python3
"""Inspect/hash split ZIP and optionally extract the single original VDI safely."""
import argparse
import bisect
import datetime
import hashlib
import io
import json
from pathlib import Path
import shutil
import struct
import zipfile


class SplitReader(io.RawIOBase):
    def __init__(self, paths):
        super().__init__()
        self.paths = list(paths)
        self.ends = []
        self.position = 0
        total = 0
        for path in self.paths:
            total += path.stat().st_size
            self.ends.append(total)
        if not total:
            raise ValueError('empty split archive')
        self.size = total

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.position

    def seek(self, offset, whence=0):
        if whence not in (0, 1, 2):
            raise ValueError('invalid seek origin')
        position = offset if whence == 0 else self.position + offset if whence == 1 else self.size + offset
        if position < 0:
            raise ValueError('negative seek')
        self.position = position
        return position

    def read(self, count=-1):
        if count < 0:
            count = max(0, self.size - self.position)
        chunks = []
        while count and self.position < self.size:
            index = bisect.bisect_right(self.ends, self.position)
            start = self.ends[index - 1] if index else 0
            amount = min(count, self.ends[index] - self.position)
            with self.paths[index].open('rb') as stream:
                stream.seek(self.position - start)
                block = stream.read(amount)
            if len(block) != amount:
                raise IOError('split file changed or short read')
            chunks.append(block)
            self.position += amount
            count -= amount
        return b''.join(chunks)


def sha256(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(4 << 20), b''):
            digest.update(block)
    return digest.hexdigest()


def disk_header(path):
    with path.open('rb') as stream:
        header = stream.read(512)
    if len(header) != 512 or struct.unpack_from('<I', header, 64)[0] != 0xbeda107f:
        raise ValueError('not a recognized VDI header')
    return {'signature': '0xbeda107f', 'version': hex(struct.unpack_from('<I', header, 68)[0]),
            'header_bytes': struct.unpack_from('<I', header, 72)[0],
            'image_type': struct.unpack_from('<I', header, 76)[0],
            'virtual_disk_bytes': struct.unpack_from('<Q', header, 368)[0],
            'block_bytes': struct.unpack_from('<I', header, 376)[0],
            'blocks_total': struct.unpack_from('<I', header, 384)[0],
            'blocks_allocated': struct.unpack_from('<I', header, 388)[0],
            'image_uuid_raw_hex': header[392:408].hex()}


def inspect(source, output, extract=False):
    paths = sorted(source.glob('artifacts_split.zip??'))
    expected = ['artifacts_split.zipa' + chr(ord('a') + i) for i in range(12)]
    if [p.name for p in paths] != expected or any(p.is_symlink() for p in paths):
        raise ValueError('require exactly the twelve regular parts zipaa through zipal')
    output.mkdir(parents=True, exist_ok=False)
    report = {'utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
              'source': str(source.resolve()), 'origin': 'user-supplied; official-record checksums unavailable',
              'hash_claim': 'local identity only, not authenticated provenance', 'parts': [], 'status': 'PREPARED BUT UNTESTED'}
    try:
        for path in paths + [source / 'README.md']:
            report['parts'].append({'name': path.name, 'bytes': path.stat().st_size, 'sha256': sha256(path)})
        with SplitReader(paths) as reader, zipfile.ZipFile(reader) as archive:
            entries = archive.infolist()
            if len(entries) != 1 or entries[0].filename != 'artifacts.vdi':
                raise ValueError('unexpected archive members; manual review required')
            info = entries[0]
            mode = info.external_attr >> 16
            if info.flag_bits & 1 or mode & 0o170000 not in (0, 0o100000):
                raise ValueError('encrypted or non-regular member')
            if info.file_size > 16 * 1024**3:
                raise ValueError('unexpected image size exceeds extraction cap')
            report['zip'] = {'member': info.filename, 'compressed_bytes': info.compress_size,
                             'uncompressed_bytes': info.file_size, 'crc32': format(info.CRC, '08x')}
            if extract:
                if shutil.disk_usage(str(output)).free < info.file_size + 2 * 1024**3:
                    raise ValueError('insufficient extraction space plus 2 GiB reserve')
                partial = output / 'artifacts.vdi.partial'
                digest = hashlib.sha256()
                count = 0
                with archive.open(info) as stream, partial.open('xb') as destination:
                    while True:
                        block = stream.read(4 << 20)
                        if not block:
                            break
                        count += len(block)
                        if count > info.file_size:
                            raise ValueError('expanded size exceeds declared value')
                        destination.write(block)
                        digest.update(block)
                if count != info.file_size:
                    raise ValueError('expanded size mismatch')
                disk = output / 'artifacts.vdi'
                partial.rename(disk)
                disk.chmod(0o444)
                report['vdi'] = {'path': str(disk.resolve()), 'bytes': count,
                                 'sha256': digest.hexdigest(), 'zip_crc_verified': True,
                                 'header': disk_header(disk), 'preserved_read_only': True}
        report['status'] = 'VERIFIED' if extract else 'PREPARED BUT UNTESTED'
    except BaseException as exc:
        report['status'] = 'BLOCKED'
        report['error'] = str(exc)
        raise
    finally:
        (output / 'inspection.json').write_text(json.dumps(report, indent=2) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--extract', action='store_true')
    args = parser.parse_args()
    report = inspect(args.source, args.output, args.extract)
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
