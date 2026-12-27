#!/bin/sh
# Every step of the lab, in order, with its output: the cases are written again,
# the files made again, every case run and checked, the oracle checked by its
# mutants, the lab scanned, and the CBOMs read.
#   TOOLS=/path/to/tools CDXGEN=/path/to/cdxgen-checkout sh run.sh > results.txt 2>&1
# TOOLS holds the Go module cache and liboqs (see the README); CDXGEN is a checkout
# of cdxgen at cdb9f7a with its node_modules. It needs Docker, jq, Java 21 or later,
# OpenSSL 3.5 or later, and the image ghcr.io/cdxgen/cdxgen:v13.9.0-arm64.
set -u
IMG=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
HERE=$(pwd)
QUIET="--disable-warning=ExperimentalWarning --disable-warning=MODULE_TYPELESS_PACKAGE_JSON"
node_here() { docker run --rm --network none -v "$HERE:/lab:ro" -w /lab --entrypoint node "$IMG" $QUIET "$@"; }
step() { echo; echo "== $1"; }
echo "run of $(date -u +%Y-%m-%dT%H:%MZ)"

step 'Write the cases'
docker run --rm --network none -v "$HERE:/lab" -w /lab --entrypoint node "$IMG" generate.mjs
step 'Make the files of files/ (OpenSSL, then the Node.js of the image)'
OPENSSL=${OPENSSL:-/opt/homebrew/bin/openssl} sh make-files.sh
step 'Run the Java, Go and Python cases'
sh run-langs.sh
step 'Run every case and check what it did (oracle.mjs)'
node_here oracle.mjs --jobs 8
step 'Check the oracle: cases changed on purpose must fail it (mutants.mjs)'
node_here mutants.mjs
step 'Scan: cdxgen 13.9.0, cdxgen master cdb9f7a, CBOMkit-theia'
sh scan.sh "$CDXGEN"
step 'Read the CBOMs (read-matrix.mjs)'
docker run --rm --network none -v "$HERE:/lab" -w /lab --entrypoint node "$IMG" $QUIET read-matrix.mjs
