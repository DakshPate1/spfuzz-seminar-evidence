#!/bin/bash
# Build AFL++ 4.10c's afl-qemu-trace (qemuafl e63c9af193, QEMU 5.2.50) in a throwaway ubuntu:18.04 container on the host.
# Nothing is installed on the host system; the container is removed after the build. Approved 2026-11-21 (~0.5 GB download).
# Output (durable): artifacts/builds/aflpp-4.10c-qemu/ with the AFL++ source archive, afl-qemu-trace, build log and provenance.json.
# usage: [MAP_SIZE_POW2=18] scripts/setup/build_qemu_trace.sh   (run from spfuzz-seminar/)
# MAP_SIZE_POW2 (default 16 = upstream) patches include/config.h in the work copy only; a non-default value writes to
# artifacts/builds/aflpp-4.10c-qemu-m<POW2>/ (2026-11-22: 18 = SPFuzz++'s map size, for the map-size sensitivity check M1).
set -euo pipefail
ROOT=$(pwd)
POW2=${MAP_SIZE_POW2:-16}
case $POW2 in 16) OUT=$ROOT/artifacts/builds/aflpp-4.10c-qemu;; 17|18|19|20) OUT=$ROOT/artifacts/builds/aflpp-4.10c-qemu-m$POW2;; *) echo "bad MAP_SIZE_POW2"; exit 1;; esac
SRC=$ROOT/artifacts/downloads/aflpp-4.10c
TAG=v4.10c
TAG_COMMIT=775861ea94d00672c9e868db329073afd699b994
QEMUAFL_COMMIT=e63c9af1937c13163cd1bc8bc276101441cbe70a
IMAGE=ubuntu:18.04
[ -e "$OUT" ] && { echo "refusing: $OUT exists"; exit 1; }
mkdir -p "$OUT" "$SRC"
exec > >(tee "$OUT/build.log") 2>&1
echo "start $(date -u +%FT%TZ)"

# 1. AFL++ source at the tag, verified against the commit the GitHub API reports for the tag.
[ -d "$SRC/AFLplusplus/.git" ] || git clone --quiet --depth 1 --branch "$TAG" https://github.com/AFLplusplus/AFLplusplus.git "$SRC/AFLplusplus"
got=$(git -C "$SRC/AFLplusplus" rev-parse HEAD)
[ "$got" = "$TAG_COMMIT" ] || { echo "tag commit mismatch: $got"; exit 1; }
[ "$(cat "$SRC/AFLplusplus/qemu_mode/QEMUAFL_VERSION")" = "${QEMUAFL_COMMIT:0:10}" ] || { echo "QEMUAFL_VERSION mismatch"; exit 1; }
git -C "$SRC/AFLplusplus" archive --format=tar.gz --prefix=AFLplusplus-4.10c/ -o "$OUT/AFLplusplus-4.10c.tar.gz" HEAD

# 2. qemuafl at the pinned commit (full history is not needed).
if [ ! -d "$SRC/qemuafl/.git" ]; then
  git init --quiet "$SRC/qemuafl"
  git -C "$SRC/qemuafl" remote add origin https://github.com/AFLplusplus/qemuafl
  git -C "$SRC/qemuafl" fetch --quiet --depth 1 origin "$QEMUAFL_COMMIT"
  git -C "$SRC/qemuafl" checkout --quiet FETCH_HEAD
fi
[ "$(git -C "$SRC/qemuafl" rev-parse HEAD)" = "$QEMUAFL_COMMIT" ] || { echo "qemuafl commit mismatch"; exit 1; }

# 3. Build in the container on a copy of the AFL++ tree (the pristine clone stays untouched).
WORK=$(mktemp -d "$ROOT/artifacts/builds/.qemu-work-XXXX")
cp -a "$SRC/AFLplusplus" "$WORK/AFLplusplus"
rm -rf "$WORK/AFLplusplus/qemu_mode/qemuafl"   # the clone holds an empty submodule placeholder here (attempt 1 nested the copy)
cp -a "$SRC/qemuafl" "$WORK/AFLplusplus/qemu_mode/qemuafl"
test -f "$WORK/AFLplusplus/qemu_mode/qemuafl/configure"
if [ "$POW2" != 16 ]; then
  sed -i "s/^#define MAP_SIZE_POW2 16$/#define MAP_SIZE_POW2 $POW2/" "$WORK/AFLplusplus/include/config.h"
  grep -q "^#define MAP_SIZE_POW2 $POW2$" "$WORK/AFLplusplus/include/config.h" || { echo "config.h patch failed"; exit 1; }
  git -C "$WORK/AFLplusplus" diff -- include/config.h > "$OUT/config.h.diff"
fi
docker pull --quiet "$IMAGE"
DIGEST=$(docker image inspect --format '{{index .RepoDigests 0}}' "$IMAGE")
docker run --rm -e HOST_IDS="$(id -u):$(id -g)" -v "$WORK:/w" "$IMAGE" bash -c '
  set -euo pipefail
  export DEBIAN_FRONTEND=noninteractive
  trap "chown -R $HOST_IDS /w" EXIT   # container runs as root; hand the tree back to the host user
  apt-get update -qq
  apt-get install -y -qq build-essential git python3 python3-setuptools ninja-build pkg-config libglib2.0-dev libpixman-1-dev flex bison ca-certificates >/dev/null
  for d in "*" /w/AFLplusplus /w/AFLplusplus/qemu_mode/qemuafl; do git config --global --add safe.directory "$d"; done   # bind-mounted tree belongs to the host user (attempt 2 failed here)
  gcc --version | head -n 1; python3 --version; ninja --version
  cd /w/AFLplusplus && make -j"$(nproc)" afl-showmap >/dev/null
  cd qemu_mode && CPU_TARGET=x86_64 ./build_qemu_support.sh
  ls -la /w/AFLplusplus/afl-qemu-trace
  ldd /w/AFLplusplus/afl-qemu-trace
'
cp "$WORK/AFLplusplus/afl-qemu-trace" "$OUT/afl-qemu-trace"
python3 - "$OUT" "$DIGEST" "$POW2" <<'PY'
import hashlib, json, sys, time, pathlib
out = pathlib.Path(sys.argv[1])
h = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
json.dump({'utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
           'aflpp_tag': 'v4.10c', 'aflpp_commit': '775861ea94d00672c9e868db329073afd699b994',
           'qemuafl_commit': 'e63c9af1937c13163cd1bc8bc276101441cbe70a', 'qemu_version': '5.2.50',
           'container_image': sys.argv[2], 'cpu_target': 'x86_64', 'map_size_pow2': int(sys.argv[3]),
           'sha256': {p.name: h(p) for p in sorted(out.iterdir()) if p.is_file() and p.name not in ('provenance.json', 'build.log')}},
          (out / 'provenance.json').open('w'), indent=2)
PY
rm -rf "$WORK"
echo "done $(date -u +%FT%TZ)"
