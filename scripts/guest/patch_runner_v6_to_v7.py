import hashlib
from pathlib import Path

p = Path.home() / 'spfuzz-research/scripts/experiments/run.py'
old = p.read_text()
assert hashlib.sha256(old.encode()).hexdigest().startswith('87b03ae7'), 'unexpected current runner'
s = old
pairs = [
    ('GRACE_S = 15\n',
     "GRACE_S = 15\nPROVENANCE_VALUES = ('archived-vm-binary', 'rebuilt-from-archived-source')\n"),
    ('    explicitly (fuzzer_commit null + fuzzer_provenance) and stays identified by fuzzer_sha256 and image_sha256."""',
     '    explicitly (fuzzer_commit null + fuzzer_provenance) and stays identified by fuzzer_sha256 and image_sha256.\n    A rebuild from the archived source tree is a different binary and must say so."""'),
    ("        if c.get('fuzzer_provenance') == 'archived-vm-binary':",
     "        if c.get('fuzzer_provenance') in PROVENANCE_VALUES:"),
    ("        return ['unresolved identity: fuzzer_commit null without fuzzer_provenance=archived-vm-binary']",
     "        return ['unresolved identity: fuzzer_commit null without a fuzzer_provenance in ' + str(PROVENANCE_VALUES)]"),
    ('            console.join(timeout=10)\n',
     '            console.join(timeout=10)\n            process.stdout.close()\n'),
]
for a, b in pairs:
    assert s.count(a) == 1, a
    s = s.replace(a, b)
assert hashlib.sha256(s.encode()).hexdigest() == '78fed4361109895b636a9cee5fa23418be3df339f058af7d96b84eb127099352', 'patched file hash mismatch'
Path(str(p) + '.v6-87b03ae7').write_text(old)
p.write_text(s)
print('patched to', '78fed4361109895b636a9cee5fa23418be3df339f058af7d96b84eb127099352'[:8])
