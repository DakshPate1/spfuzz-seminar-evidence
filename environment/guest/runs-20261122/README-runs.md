# Guest console evidence, 2026-11-22 (benchmark phase: C0, P2, P4, M1, overhead, close-out)

The only guest-to-host channel under the isolation rules is the console: every number transcribed into
`results/reports/data/benchmark-repro-*.json` comes from one of these screenshots (`VBoxManage controlvm screenshotpng`).
Text files are the exact bundles typed into the guest (`keyboardputfile`). Checksums: `console-SHA256SUMS` (verify with
`cd console && sha256sum -c ../console-SHA256SUMS`). Files from 2026-11-21 (P1/P3/pre-flight and the 01:xx typing of v10) are in
`../runs-20261121/console/` (file dates are UTC mtimes; `g-` prefix = from the session's guest/ scratch folder).

| file | shows | used for |
|---|---|---|
| g-v10.txt, g-v10a.txt, g-v10b.txt | tooling v10 bundle (split at the 64 KiB keyboardputfile limit) | runner v10, derive_config v6, gcov_replay v2.1, cov_summary, exec_sampler, guest scripts |
| g-du.png, g-st.png, g-sm.png, g-a.png, g-b.png, g-go2.txt, g-sm.txt | disk/state checks, smoke2 result, chain launch | pre-P2 checks, smoke2 |
| shot-mount.png | operator's privileged remount of /mnt/iso | M1 preparation |
| shot-copy.png | ISO SHA256SUMS OK, afl-qemu-trace c66861fd copied; cov1 done; P2 progress at 08:32Z | C0, M1 prep |
| shot-cov1.png, shot-cov1b.png | C0 per-run and median arcs, seed baselines | benchmark-repro-p1-cov.json |
| shot-status.png | P2 progress at 10:59Z | log |
| shot-status2.png | chain done; M1_DONE suspiciously early | M1 failure discovery |
| shot-m1.png, shot-m1b.png, shot-m1c.png | M1 attempt 1: exit 1, PROGRAM ABORT map 262144 > 65536 (afl-forkserver.c:1116) | M1 BLOCKED record |
| shot-src.png | vanilla 4.10c config.h MAP_SIZE_POW2 16 and afl-fuzz.c:2220 QEMU-mode reset | M1 root cause |
| shot-build.png | afl-fuzz rebuilt with MAP_SIZE_POW2 18, BUILD_RC 0 | M1 attempt 2 |
| m1b.txt, shot-m1btype.png | m1b.sh typed, guest hash f802c220 | M1 attempt 2 |
| shot-m1bsmoke.png | m1b smoke: exit 0, 7993 execs, map 262144 | M1 attempt 2 |
| shot-cov2a.png | all 21 P2/P4 rows: queue, sample, union arcs, execs, samples, cap | benchmark-repro-p2.json, -p4.json |
| shot-m1bdone.png | M1 attempt 2: three runs exit 0, execs 468032 / 495203 / 453660, last-60 s exec/s | benchmark-repro-m1.json |
| ovh.txt, shot-ovh.png | sampler_overhead.py typed (56d4739c) and its per-cell results | benchmark-repro-overhead.json |
| wrap.txt, shot-wrap1.png .. shot-wrap4.png | wrap.sh typed (21c4691e), archive SUMMARY hashes, TAR_OK, 0 FAILED, per-stage inventory | docs/data-inventory-20261122.md |
| (in ../runs-20261121/console) run.v8.py, run.v9.good, gcov_replay.v1.py, gr.good, p1.good | earlier tool versions kept locally during edits | provenance of runner/gcov_replay versions |
