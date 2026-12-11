#!/bin/bash
# wrap.sh (run INSIDE the guest, unprivileged, 2026-11-22): close-out archive of the benchmark phase. Changes nothing outside
# results/archive-20261122/. Raw data cannot leave the guest under the isolation rules (no shares, clipboard, guest control),
# so it stays in the VM disk, fixed by snapshot, and is made verifiable here:
#  1. MANIFEST.sha256: SHA-256 of every file under results/ (except this archive), configs/, scripts/, bin/ and the
#     self-built fuzzer directories, sorted by path.
#  2. text-artifacts.tar.gz: every text artefact (logs, runner output, manifests, fuzzer_stats, plot_data, JSON, configs,
#     scripts); queues, samples, crashes and coverage builds are excluded (binary, large, and covered by the manifest).
#  3. INVENTORY.txt: per run directory: size, file count, queue entries, samples.
#  4. SUMMARY.txt: counts and the SHA-256 of 1-3, to be photographed and transcribed on the host.
H=$HOME/spfuzz-research; cd $H
A=results/archive-20261122
test -e $A && { echo "archive exists, not overwriting"; exit 1; }
mkdir -p $A
echo "WRAP start $(date -u +%FT%TZ)" > $A/SUMMARY.txt
find results configs scripts bin worktrees/aflpp-m18 worktrees/aflpp-m18b worktrees/AFLplusplus-4.10c/afl-fuzz -path $A -prune -o -type f -print0 2>/dev/null | sort -z | xargs -0 sha256sum > $A/MANIFEST.sha256
find results configs scripts -path $A -prune -o -type f \( -name '*.log' -o -name '*.nohup' -o -name '*.csv' -o -name '*.md' -o -name '*.txt' -o -name '*.json' -o -name '*.jsonl' -o -name 'fuzzer_stats' -o -name 'plot_data' -o -name 'cmdline' -o -name '*.sh' -o -name '*.py' -o -name '*.c' \) -print 2>/dev/null | grep -v -e '/queue/' -e '/samples/' -e '/crashes/' -e '/hangs/' | sort > $A/text-files.list
tar -czf $A/text-artifacts.tar.gz -T $A/text-files.list
for d in results/raw/*/; do
  n=$(find $d -type f | wc -l); q=$(ls $d/afl/default/queue 2>/dev/null | wc -l); s=$(ls $d/samples 2>/dev/null | wc -l)
  echo "$(du -sm $d | cut -f1)MB files $n queue $q samples $s $d"
done > $A/INVENTORY.txt
{
  echo "files_hashed $(wc -l < $A/MANIFEST.sha256)"
  echo "text_files $(wc -l < $A/text-files.list) tar_bytes $(stat -c %s $A/text-artifacts.tar.gz)"
  echo "run_dirs $(wc -l < $A/INVENTORY.txt) raw_mb $(du -sm results/raw | cut -f1) free_mb $(df -m . | tail -1 | tr -s ' ' | cut -d' ' -f4)"
  sha256sum $A/MANIFEST.sha256 $A/text-artifacts.tar.gz $A/text-files.list $A/INVENTORY.txt
  echo "WRAP_DONE $(date -u +%FT%TZ)"
} >> $A/SUMMARY.txt
