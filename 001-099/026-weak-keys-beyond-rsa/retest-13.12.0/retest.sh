#!/bin/sh
# The certificates and public keys of note 026, scanned again by four releases of cdxgen: 13.9.0 (the one of the note),
# 13.10.1, 13.11.0 and 13.12.0. Only the CBOM part of the lab: no library, badkeys or CBOMkit-theia is run here.
# It needs Docker, the four images and Python 3 with cryptography 51. Every container runs with the network off.
# On Intel or AMD: ARCH=amd64 sh retest.sh, which we did not run.
#
#   sh retest.sh > results.txt 2>&1
set -u

VERSIONS="13.9.0 13.10.1 13.11.0 13.12.0"
ARCH=${ARCH:-arm64}
HERE=$(cd "$(dirname "$0")" && pwd)
LAB=$(dirname "$HERE")
WORK="$HERE/work"

image() { echo "ghcr.io/cdxgen/cdxgen:v$1-$ARCH"; }
fail() { echo "STOPPED: $1"; exit 1; }

mkdir -p "$WORK/out" "$HERE/cboms"
cp "$LAB/der.py" "$LAB/oracle.py" "$LAB/make-cases.py" "$LAB/make-files.py" "$WORK/" || fail "the copy of the lab's scripts"

echo "== Versions"
date -u '+Run on %d %b %Y, %H:%M UTC'
for version in $VERSIONS; do
  docker image inspect "$(image "$version")" --format '{{index .RepoDigests 0}}' || fail "no image of $version. Get it with: docker pull $(image "$version")"
done

echo
echo "== 1. The oracle checks itself, and the 44 keys are written again, as 88 files"
python3 -I "$WORK/oracle.py" && python3 -I "$WORK/make-cases.py" && python3 -I "$WORK/make-files.py" || fail "the files"

echo
echo "== 2. The scans: cdxgen --include-crypto --spec-version 1.7 -o <output> <folder>"
for version in $VERSIONS; do
  rm -f "$WORK/out/cbom-$version.json"
  docker run --rm --network none -v "$WORK/files:/app:ro" -v "$WORK/out:/out" "$(image "$version")" \
    --include-crypto --spec-version 1.7 -o "/out/cbom-$version.json" /app > "$WORK/$version.log" 2>&1 || fail "cdxgen $version: exit code not zero"
  [ -s "$WORK/out/cbom-$version.json" ] || fail "cdxgen $version wrote no CBOM"
  cp "$WORK/out/cbom-$version.json" "$HERE/cboms/"
  echo "cboms/cbom-$version.json"
done

echo
echo "== 3. The CBOMs against the cases"
# shellcheck disable=SC2086
python3 -I "$HERE/tables.py" "$WORK/cases" $VERSIONS || fail "the tables"
