#!/bin/sh
# Builds the Rust cases (cases/rust, one Cargo.lock) six ways, with and without the
# feature `vendored`, with and without a liboqs that pkg-config can find:
#
#   A  default features, no system liboqs
#   B  default features, system liboqs 0.13.0 (TOOLS/liboqs-0.13.0, built by build-liboqs.sh)
#   C  --features oqs/vendored, no system liboqs
#   D  --features oqs/vendored, system liboqs 0.13.0
#   E  default features, system liboqs 0.16.0 (the build of an earlier lab, TOOLS028/liboqs)
#   F  default features, system liboqs 0.16.0, LIBOQS_NO_VENDOR=1
#
# For each it keeps, in work/builds/<id>/: what pkg-config offered (pkgconfig.txt),
# the exit code of cargo (exit.txt), the whole log of `cargo build -vv` (build.log),
# what the build script of oqs-sys told cargo to link (oqs-sys-output.txt), and, for
# every program, the shared libraries it needs (readelf), whether it carries
# liboqs's OQS_version itself (nm) and its size (link.tsv, by link-facts.sh). Cargo
# builds in the container's own /target: with target/ in a folder mounted from macOS,
# rustc now and then missed a crate cargo had just built (error E0463). The programs
# are copied to work/builds/<id>/target/release/; one, r001, also to work/bins/<id>/
# for the scans of programs. Everything runs in the cdxgen image with the network off.
#   TOOLS=/path/to/031/tools TOOLS028=/path/to/028/tools sh build.sh [A B C ...]
set -u
IMG=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
HERE=$(pwd)
TOOLS=${TOOLS:?set TOOLS to the folder with cargo-home/ and liboqs-0.13.0/}
TOOLS028=${TOOLS028:?set TOOLS028 to the tools folder of an earlier lab}
SYS13=/tools/liboqs-0.13.0/lib64/pkgconfig
SYS16=/tools028/liboqs/lib64/pkgconfig

one() {
  id=$1 features=$2 pkgpath=$3 novendor=$4
  rm -rf "$HERE/work/builds/$id" "$HERE/work/bins/$id" && mkdir -p "$HERE/work/builds/$id" "$HERE/work/bins/$id"
  echo "build $id: features [${features:-default}], PKG_CONFIG_PATH [${pkgpath}], LIBOQS_NO_VENDOR [${novendor}]"
  docker run --rm --network none -u 0 -v "$HERE/cases/rust:/src:ro" -v "$HERE/link-facts.sh:/link-facts.sh:ro" \
    -v "$HERE/work/builds/$id:/work" -v "$HERE/work/bins/$id:/bins" \
    -v "$TOOLS:/tools:ro" -v "$TOOLS028:/tools028:ro" \
    -e CARGO_HOME=/cargo-home -e LIBCLANG_PATH=/usr/lib -e CARGO_TARGET_DIR=/target \
    -e PATH=/tools028/pybuild/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin -e PYTHONPATH=/tools028/pybuild \
    -e FEATURES="$features" -e PKGPATH="$pkgpath" -e NOVENDOR="$novendor" -w /src --entrypoint sh "$IMG" -c '
    # A writable copy of the crate registry, so no build changes TOOLS.
    cp -R /tools/cargo-home /cargo-home
    [ -n "$PKGPATH" ] && export PKG_CONFIG_PATH=$PKGPATH
    [ -n "$NOVENDOR" ] && export LIBOQS_NO_VENDOR=$NOVENDOR
    pkg-config --modversion liboqs > /work/pkgconfig.txt 2>/dev/null || echo none > /work/pkgconfig.txt
    cargo build --offline --locked --release -vv $FEATURES > /work/build.log 2>&1
    echo $? > /work/exit.txt
    for f in /target/release/build/oqs-sys-*/output; do [ -f "$f" ] && cat "$f"; done > /work/oqs-sys-output.txt
    sh /link-facts.sh /target/release > /work/link.tsv
    mkdir -p /work/target/release
    for b in /target/release/r[0-9][0-9][0-9]; do [ -f "$b" ] && cp "$b" /work/target/release/; done
    [ -f /target/release/r001 ] && cp /target/release/r001 /bins/
    echo "  exit $(cat /work/exit.txt), pkg-config: $(cat /work/pkgconfig.txt), programs: $(wc -l < /work/link.tsv), link: $(grep -h "rustc-link-lib" /work/oqs-sys-output.txt | paste -sd" " -)"
  '
}

for id in ${*:-A B C D E F}; do
  case $id in
    A) one A "" "" "" ;;
    B) one B "" "$SYS13" "" ;;
    C) one C "--features oqs/vendored" "" "" ;;
    D) one D "--features oqs/vendored" "$SYS13" "" ;;
    E) one E "" "$SYS16" "" ;;
    F) one F "" "$SYS16" 1 ;;
    *) echo "no build $id"; exit 2 ;;
  esac
done
