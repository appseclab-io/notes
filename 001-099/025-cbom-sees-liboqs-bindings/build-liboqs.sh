#!/bin/sh
# Builds the "system" liboqs the lab offers: liboqs 0.13.0 as a shared library, from
# the copy of its source inside the oqs-sys 0.11.0+liboqs-0.13.0 crate (no other
# download), with the options oqs-sys gives its own vendored build (OQS_DIST_BUILD,
# OQS_USE_OPENSSL, only the library); and liboqs 0.16.0 with two sets only, from the
# source an earlier lab cloned (TOOLS028/liboqs-src, tag 0.16.0). Three installs:
#   TOOLS/liboqs-0.13.0       every algorithm
#   TOOLS/liboqs-0.13.0-min   only ML-KEM-768 and ML-DSA-65 (OQS_MINIMAL_BUILD),
#                             the same version and the same file name
#   TOOLS/liboqs-0.16.0-min   the same two sets, liboqs 0.16.0 (the file name of
#                             the full 0.16.0 of an earlier lab)
# It runs in the cdxgen image with the network off. CMake and Ninja come from the
# tools of an earlier lab (TOOLS028/pybuild, pip packages cmake 4.5.1 and ninja 1.13.2).
# An install that is already there is kept: delete its folder to build it again.
#   TOOLS=/path/to/031/tools TOOLS028=/path/to/028/tools sh build-liboqs.sh
set -u
IMG=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
TOOLS=${TOOLS:?set TOOLS to the folder with cargo-home/}
TOOLS028=${TOOLS028:?set TOOLS028 to the tools folder of an earlier lab}
CRATE=cargo-home/registry/cache/index.crates.io-1949cf8c6b5b557f/oqs-sys-0.11.0+liboqs-0.13.0.crate
[ -f "$TOOLS/$CRATE" ] || { echo "no $CRATE in TOOLS: fetch the crates first (see the README)"; exit 1; }
docker run --rm --network none -u 0 -v "$TOOLS:/tools" -v "$TOOLS028:/tools028:ro" \
  -e PATH=/tools028/pybuild/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin -e PYTHONPATH=/tools028/pybuild \
  --entrypoint sh "$IMG" -c '
  set -e
  rm -rf /tmp/src && mkdir -p /tmp/src && tar xzf "/tools/'"$CRATE"'" -C /tmp/src
  SRC=/tmp/src/oqs-sys-0.11.0+liboqs-0.13.0/liboqs
  grep -m1 "set(OQS_VERSION_TEXT" $SRC/CMakeLists.txt
  one() {
    if [ ! -f "/tools/$1/lib64/liboqs.so" ]; then
      rm -rf /tmp/build "/tools/$1" && cmake -S ${3:-$SRC} -B /tmp/build -GNinja -DCMAKE_BUILD_TYPE=Release \
        -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON -DOQS_DIST_BUILD=ON -DOQS_USE_OPENSSL=ON \
        -DCMAKE_INSTALL_PREFIX="/tools/$1" "$2" > "/tools/$1.log" 2>&1
      cmake --build /tmp/build >> "/tools/$1.log" 2>&1 && cmake --install /tmp/build >> "/tools/$1.log" 2>&1
    fi
    echo "$1: $(ls /tools/$1/lib64/ | tr "\n" " ")"
    echo "  pkg-config: $(PKG_CONFIG_PATH=/tools/$1/lib64/pkgconfig pkg-config --modversion liboqs)"
    echo "  soname: $(readelf -d /tools/$1/lib64/liboqs.so | sed -n "s/.*SONAME.*\[\(.*\)\]/\1/p")"
    echo "  ML-KEM symbols: $(nm -D --defined-only /tools/$1/lib64/liboqs.so | grep -c " OQS_KEM_ml_kem_[0-9]*_keypair$"), ML-DSA: $(nm -D --defined-only /tools/$1/lib64/liboqs.so | grep -c " OQS_SIG_ml_dsa_[0-9]*_keypair$")"
  }
  one liboqs-0.13.0 -DOQS_ALGS_ENABLED=All
  one liboqs-0.13.0-min "-DOQS_MINIMAL_BUILD=KEM_ml_kem_768;SIG_ml_dsa_65"
  git -C /tools028/liboqs-src describe --tags 2>/dev/null || true
  one liboqs-0.16.0-min "-DOQS_MINIMAL_BUILD=KEM_ml_kem_768;SIG_ml_dsa_65" /tools028/liboqs-src
'
