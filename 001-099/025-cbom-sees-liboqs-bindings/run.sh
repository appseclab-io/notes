#!/bin/sh
# Every step of the lab, in order, with its output: the versions of the tools, the
# cases written again, the system liboqs built (kept when already there), the Rust
# programs built six ways,
# every case run and checked, the oracle checked by its mutants, the lab scanned,
# and the CBOMs read. Everything runs in containers with the network off.
#   TOOLS=/path/to/031/tools TOOLS028=/path/to/028/tools CDXGEN=/path/to/cdxgen-checkout sh run.sh > results.txt 2>&1
# TOOLS holds the crates (cargo-home), the wheels and the liboqs this lab builds;
# TOOLS028 holds what an earlier lab fetched: liboqs 0.16.0 and its source, liboqs-python
# 0.16.0.2 (pyoqs) and CMake and Ninja (pybuild). CDXGEN is a checkout of cdxgen at
# cdb9f7a with its node_modules. It needs Docker, jq and the image
# ghcr.io/cdxgen/cdxgen:v13.9.0-arm64. The Sonar step is apart: sonar-scan.sh.
set -u
IMG=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
HERE=$(pwd)
: "${TOOLS:?set TOOLS}" "${TOOLS028:?set TOOLS028}" "${CDXGEN:?set CDXGEN}"
export TOOLS TOOLS028
QUIET="--disable-warning=ExperimentalWarning --disable-warning=MODULE_TYPELESS_PACKAGE_JSON"
node_here() { docker run --rm --network none -v "$HERE:/lab" -w /lab --entrypoint node "$IMG" $QUIET "$@"; }
step() { echo; echo "== $1"; }
echo "run of $(date -u +%Y-%m-%dT%H:%MZ)"

step 'The tools'
echo "cdxgen image: $IMG, $(docker image inspect --format '{{index .RepoDigests 0}}' "$IMG" | sed 's/.*@//')"
echo "CBOMkit-theia image: $(sed -n 's/^THEIA=//p' scan.sh)"
echo "cdxgen master: $(git -C "$CDXGEN" log -1 --format='%h, %cI' 2>/dev/null || echo 'not a git checkout'); its plugins: $(jq -r '"\(.name) \(.version)"' "$CDXGEN"/node_modules/.pnpm/@cdxgen+cdxgen-plugins-bin-linux-arm64@*/node_modules/@cdxgen/cdxgen-plugins-bin-linux-arm64/package.json 2>/dev/null)"
docker run --rm --network none -v "$TOOLS028:/tools028:ro" --entrypoint sh "$IMG" -c '
  . /etc/os-release; echo "$PRETTY_NAME, $(uname -m)"
  cdxgen --version 2>/dev/null | head -1 | tr -d "\033" | sed "s/\[[0-9;]*m//g"
  rustc --version; python3 --version; echo "Node.js $(node --version)"
  clang --version | head -1; gcc --version | head -1; echo "pkgconf $(pkgconf --version)"; rpm -q openssl-libs
  echo "From TOOLS028: $(PYTHONPATH=/tools028/pybuild /tools028/pybuild/bin/cmake --version | head -1), Ninja $(PYTHONPATH=/tools028/pybuild /tools028/pybuild/bin/ninja --version)"'

step 'Write the cases (generate.mjs)'
node_here generate.mjs
# One hash for every file of cases/ and controls/: the same in two runs means generate.mjs wrote the same cases.
echo "cases/ and controls/: $(find cases controls -type f | LC_ALL=C sort | xargs shasum -a 256 | shasum -a 256 | cut -c1-64)"
step 'The system liboqs: 0.13.0, 0.13.0 with two sets, 0.16.0 with two sets (build-liboqs.sh)'
sh build-liboqs.sh
step 'Build the Rust programs six ways (build.sh)'
sh build.sh
step 'Run every case in every variant (run-cases.sh)'
sh run-cases.sh
step 'Check every build and every run (oracle.mjs)'
node_here oracle.mjs
step 'Check the oracle: mistakes planted on purpose must fail it (mutants.sh, mutants.mjs)'
sh mutants.sh
node_here mutants.mjs
step 'Scan: cdxgen 13.9.0, cdxgen master cdb9f7a, CBOMkit-theia (scan.sh)'
sh scan.sh "$CDXGEN"
step 'Read the CBOMs (read-matrix.mjs)'
node_here read-matrix.mjs
