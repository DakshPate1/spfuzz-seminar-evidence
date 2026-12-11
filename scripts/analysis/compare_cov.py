#!/usr/bin/env python3
"""Validate gcov_replay v2 against v1 output (run INSIDE the guest).
usage: compare_cov.py V1_JSON V2_TEXT_JSON V2_INTERMEDIATE_JSON
Runs are matched by queue_dir. v2 text must equal v1 exactly (totals and per file); intermediate must equal text on every
.c file the text mode measures; files that only intermediate measures (objects without a .c beside them) are listed."""
import json
import sys


def load(path):
    report = json.load(open(path))
    return {run['queue_dir']: (label, run) for label, run in report['runs'].items()}


def main():
    v1, text, inter = (load(p) for p in sys.argv[1:4])
    ok = True
    for queue, (label, t) in sorted(text.items()):
        tt = t['totals']
        line = ['%s taken/total text %d/%d' % (label, tt['branch_arcs_taken'], tt['branch_arcs_total'])]
        if queue in v1:
            o = v1[queue][1]
            same = o['totals'] == tt and o['per_file'] == t['per_file']
            ok &= same
            line.append('v1 %d/%d %s' % (o['totals']['branch_arcs_taken'], o['totals']['branch_arcs_total'], 'EQUAL' if same else 'DIFF'))
        if queue in inter:
            i = inter[queue][1]
            diff = [name for name, row in t['per_file'].items() if i['per_file'].get(name) != row]
            extra = sorted(set(i['per_file']) - set(t['per_file']))
            ok &= not diff
            line.append('int %d/%d files-differ %d extra %d %s' % (i['totals']['branch_arcs_taken'], i['totals']['branch_arcs_total'],
                                                                 len(diff), len(extra), ' '.join(extra)[:60]))
        print(' | '.join(line))
    print('V2_VALIDATION', 'PASS' if ok else 'FAIL')


if __name__ == '__main__':
    main()
