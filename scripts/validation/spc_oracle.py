"""Offline set-semantics oracle, NOT the upstream encoder, bitmap or theta selector."""
import hashlib
import json


def patterns(events, theta, window='combined', parameters='auto', selected=None):
    if type(theta) is not int or theta < 1:
        raise ValueError('theta must be a positive integer')
    if window not in ('combined', 'theta', '2theta', 'full'):
        raise ValueError('unknown window')
    if parameters not in ('auto', 'none', 'all'):
        raise ValueError('unknown parameter policy')
    if parameters == 'auto' and selected is None:
        raise ValueError('auto requires a frozen upstream-selected parameter mask')
    encoded = []
    for event in events:
        params = event['parameters']
        keys = sorted(params) if parameters == 'all' else sorted(selected.get(event['name'], [])) if parameters == 'auto' else []
        encoded.append([event['name'], [[key, params[key]] for key in keys]])
    lengths = {'theta': [theta], '2theta': [2 * theta], 'full': [len(events)],
               'combined': [theta, 2 * theta, len(events)]}[window]
    return {hashlib.sha256(json.dumps(encoded[i:i+n], sort_keys=True, separators=(',', ':')).encode()).hexdigest()
            for n in lengths if n > 0 for i in range(len(events) - n + 1)}


def stability(bitmaps):
    if len(bitmaps) != 8 or not bitmaps[0] or len({len(x) for x in bitmaps}) != 1:
        raise ValueError('require eight equally sized nonempty raw bitmaps')
    total = len(bitmaps[0])
    active = [i for i in range(total) if any(b[i] for b in bitmaps)]
    unchanged = sum(len({b[i] for b in bitmaps}) == 1 for i in range(total))
    stable_active = sum(len({b[i] for b in bitmaps}) == 1 for i in active)
    return {'all_byte_stability_pct': 100.0 * unchanged / total,
            'active_byte_stability_pct': 100.0 * stable_active / len(active) if active else None,
            'active_bytes': len(active), 'bitmap_bytes': total,
            'exact_match': all(b == bitmaps[0] for b in bitmaps)}
