#!/bin/sh
# Runs every case once per variant, with run-cases.mjs, and writes
# work/runs/<variant>.jsonl. All in the cdxgen image with the network off.
#
#   A, B, C, D, E  the 104 Rust programs of each build of build.sh; B runs with
#                  LD_LIBRARY_PATH at the system liboqs 0.13.0 it was linked to
#   B-min          the programs of build B with LD_LIBRARY_PATH at the liboqs
#                  0.13.0 that has only ML-KEM-768 and ML-DSA-65 (same file name)
#   P1             the 74 Python programs, liboqs-python 0.16.0.2, with
#                  OQS_INSTALL_PATH at liboqs 0.16.0 (the build of an earlier lab)
#   P2             the same, with liboqs 0.13.0 also installed in the system
#                  (its folder added to the cache of ldconfig)
#   P3             one Python program with no liboqs anywhere
#   P4             like P2, but the liboqs in the system is a 0.16.0 that has only
#                  ML-KEM-768 and ML-DSA-65 (build-liboqs.sh)
#
#   TOOLS=/path/to/031/tools TOOLS028=/path/to/028/tools sh run-cases.sh [variant ...]
set -u
IMG=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
HERE=$(pwd)
TOOLS=${TOOLS:?set TOOLS to the folder with liboqs-0.13.0/}
TOOLS028=${TOOLS028:?set TOOLS028 to the tools folder of an earlier lab}
mkdir -p work/runs

rust() {
  variant=$1 build=$2 libdir=$3
  docker run --rm --network none -u 0 -v "$HERE:/lab:ro" -v "$HERE/work/builds/$build/target/release:/bins:ro" \
    -v "$TOOLS:/tools:ro" -v "$HERE/work/runs:/runs" -e LD_LIBRARY_PATH="$libdir" \
    --entrypoint node "$IMG" /lab/run-cases.mjs --variant "$variant" --lang rust --dir /bins --out "/runs/$variant.jsonl"
}
# python <variant> <shell commands before the run> <OQS_INSTALL_PATH> [more arguments of run-cases.mjs]
python() {
  variant=$1 setup=$2 install=$3
  shift 3
  docker run --rm --network none -u 0 -v "$HERE:/lab:ro" -v "$TOOLS:/tools:ro" -v "$TOOLS028:/tools028:ro" -v "$HERE/work/runs:/runs" \
    -e PYTHONPATH=/tools028/pyoqs -e PYTHONDONTWRITEBYTECODE=1 -e HOME=/tmp/home -e OQS_INSTALL_PATH="$install" \
    --entrypoint sh "$IMG" -c "$setup node /lab/run-cases.mjs --variant $variant --lang python --dir /lab/cases/python --out /runs/$variant.jsonl $*"
}

for variant in ${*:-A B C D E B-min P1 P2 P3 P4}; do
  case $variant in
    A | C | D | E) rust "$variant" "$variant" "" ;;
    B) rust B B /tools/liboqs-0.13.0/lib64 ;;
    B-min) rust B-min B /tools/liboqs-0.13.0-min/lib64 ;;
    P1) python P1 "" /tools028/liboqs ;;
    P2) python P2 "echo /tools/liboqs-0.13.0/lib64 > /etc/ld.so.conf.d/lab031.conf && ldconfig && ldconfig -p | grep liboqs &&" /tools028/liboqs ;;
    P3) python P3 "" /tmp/nowhere --only p001 ;;
    P4) python P4 "echo /tools/liboqs-0.16.0-min/lib64 > /etc/ld.so.conf.d/lab031.conf && ldconfig && ldconfig -p | grep liboqs &&" /tools028/liboqs ;;
    *) echo "no variant $variant"; exit 2 ;;
  esac
done
