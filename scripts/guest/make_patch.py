#!/usr/bin/env python3
"""Host tool: turn (old, new) into a small ASCII patch script for the guest. The generated script checks the old file's hash,
applies unique-match replacements, checks the new hash, keeps the old file as <name>.<tag>, then writes the new one.
usage: make_patch.py OLD NEW GUEST_PATH_RELATIVE_TO_HOME TAG OUTPUT"""
import difflib
import hashlib
from pathlib import Path
import sys


def hunks(old, new):
    a, b = old.splitlines(True), new.splitlines(True)
    out = []
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag == 'equal':
            continue
        before, after = 0, 0
        while True:
            old_block = ''.join(a[max(0, i1 - before):min(len(a), i2 + after)])
            new_block = ''.join(b[max(0, j1 - before):min(len(b), j2 + after)])
            if old_block and old.count(old_block) == 1:
                out.append((old_block, new_block))
                break
            before, after = before + 1, after + 1
            if before > 40:
                raise SystemExit('cannot make a unique hunk')
    return out


def main():
    old_path, new_path, guest_rel, tag, output = sys.argv[1:6]
    old, new = Path(old_path).read_text(), Path(new_path).read_text()
    old_hash, new_hash = hashlib.sha256(old.encode()).hexdigest(), hashlib.sha256(new.encode()).hexdigest()
    pairs = hunks(old, new)
    check = old
    for a, b in pairs:
        assert check.count(a) == 1
        check = check.replace(a, b)
    assert check == new, 'hunks do not reproduce the new file'
    body = ("import hashlib\nfrom pathlib import Path\n\np = Path.home() / %r\nold = p.read_text()\n"
            "assert hashlib.sha256(old.encode()).hexdigest() == %r, 'unexpected current file'\ns = old\npairs = [\n" % (guest_rel, old_hash))
    for a, b in pairs:
        body += "    (%r,\n     %r),\n" % (a, b)
    body += ("]\nfor a, b in pairs:\n    assert s.count(a) == 1, a\n    s = s.replace(a, b)\n"
             "assert hashlib.sha256(s.encode()).hexdigest() == %r, 'patched file hash mismatch'\n"
             "Path(str(p) + '.' + %r).write_text(old)\np.write_text(s)\nprint('patched to', %r[:12])\n" % (new_hash, tag, new_hash))
    assert all(ord(c) < 128 for c in body) and chr(96) not in body
    Path(output).write_text(body)
    print('hunks', len(pairs), 'old', old_hash[:12], 'new', new_hash[:12], 'bytes', len(body))


if __name__ == '__main__':
    main()
