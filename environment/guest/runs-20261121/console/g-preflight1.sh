#!/bin/bash
# preflight1.sh: read-only checks for the benchmark phase. Unprivileged. Writes one text file.
O=$HOME/spfuzz-research/results/preflight-20261121/pf1.txt
B=$HOME/SPFuzz/benchmarks
{
echo "== kernel $(uname -r)"
echo "== qemu SPFuzz++"; ls -la $HOME/SPFuzz/SPFuzz++/afl-qemu-trace 2>&1 | cut -c1-90; ls $HOME/SPFuzz/SPFuzz++/qemu_mode 2>&1 | tr '\n' ' '; echo
echo "== qemu SPFuzz"; ls -la $HOME/SPFuzz/SPFuzz/afl-qemu-trace 2>&1 | cut -c1-90; ls $HOME/SPFuzz/SPFuzz/qemu_mode 2>&1 | tr '\n' ' '; echo
echo "== qemu anywhere"; find / -xdev \( -name 'afl-qemu-trace*' -o -name qemuafl -o -name 'qemu-*.tar*' \) 2>/dev/null | head -n 8
echo "== pkgs"; dpkg -l 2>/dev/null | awk '/^ii/{print $2" "$3}' | grep -E '^(afl|afl\+\+|qemu[a-z-]*|ninja-build|meson|libglib2.0-dev|bison|flex|libpixman-1-dev|python3-dev|git|pkg-config) ' | tr '\n' ';'; echo
echo "== nearpy"; python3 -c 'import nearpy; print("py3 nearpy ok")' 2>&1 | tail -n 1; python -c 'import nearpy; print("py2 nearpy ok")' 2>&1 | tail -n 1
for z in gzip/gzip.zip cert-basic/certbasic.zip; do
  echo "== gcno dirs $z"; unzip -Z1 $B/$z | grep '\.gcno$' | sed 's#/[^/]*$##' | sort | uniq -c | tr -s ' ' | tr '\n' ';'; echo
  echo "== gcno sample $z"; unzip -Z1 $B/$z | grep '\.gcno$' | head -n 4 | tr '\n' ' '; echo
  echo "== gcda dirs $z"; unzip -Z1 $B/$z | grep '\.gcda$' | sed 's#/[^/]*$##' | sort | uniq -c | tr -s ' ' | tr '\n' ';'; echo
  echo "== exec-like $z"; unzip -Z1 $B/$z | grep -E '(/gzip|/cert-basic|libksba\.so[.0-9]*|libksba\.a)$' | tr '\n' ' '; echo
done
for t in $B/cert-basic/cert-basic $B/gzip/gzip; do echo "== $t"; file -b $t | cut -c1-100; ldd $t 2>&1 | grep -v -E 'vdso|ld-linux' | awk '{print $1"=>"$3}' | tr '\n' ' '; echo; done
echo "== gzip version"; $B/gzip/gzip --version 2>&1 | head -n 1
echo "== cert1 queues"
for q in $HOME/spfuzz-research/results/raw/cert1-*/afl/default/queue; do
  t=$(ls $q | grep -c '^id:'); o=$(ls $q | grep -c 'orig:'); c=$(ls $q | grep -c '+cov')
  r=${q%/afl/default/queue}; echo "${r##*/} total $t orig $o new $((t-o)) cov $c nocov $((t-o-c))"
done
echo "== cert1 argv"; grep -h -o '"target_argv": [^]]*]' $HOME/spfuzz-research/results/raw/cert1-base-r1/manifest.json 2>/dev/null | head -n 1; cat $HOME/spfuzz-research/results/raw/cert1-base-r1/afl/default/cmdline 2>/dev/null | tr '\n' ' '; echo
echo "== disk"; df -h / | tail -n 1
} > $O 2>&1
wc -l $O
