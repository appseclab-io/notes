#!/bin/sh
# Scans cases/ and files/ with cdxgen 13.9.0 and 13.12.0 (images), cdxgen master at SOURCE,
# CBOMkit-theia, and CBOMkit 3.0.0-beta.3 (the release bundle for Linux arm64, run inside the
# cdxgen 13.12.0 image for its Linux userland). The two CBOMkit tools are scored on keys and certificates only
# (they wrote no entry for our .js files). Network off, scanned folder read-only. Writes cboms/ and work/*.log.
#   sh scan.sh /path/to/cdxgen-checkout /path/to/cbomkit   (the folder with bin/ and lib/ of the bundle)
set -u
IMG=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
NEW=ghcr.io/cdxgen/cdxgen:v13.12.0-arm64
THEIA=ghcr.io/cbomkit/cbomkit-theia@sha256:a8ff14d704bee22b3b870555c9178ca82d2318320e5ed759ebfd8e30b6fa6981
SOURCE=cdb9f7ae7
HERE=$(pwd); CDXGEN=$1; CBOMKIT=$2
release() { docker run --rm --network none -v "$1:/app:ro" -v "$HERE/cboms:/out" "$IMG" --include-crypto --spec-version 1.7 -o "/out/$2" /app > "$HERE/work/$2.log" 2>&1; }
master() { docker run --rm --network none -v "$CDXGEN:/opt/cdxgen-src:ro" -v "$1:/app:ro" -v "$HERE/cboms:/out" --entrypoint node "$IMG" /opt/cdxgen-src/bin/cdxgen.js --include-crypto --spec-version 1.7 --no-progress --color never -o "/out/$2" /app > "$HERE/work/$2.log" 2>&1; }
newrel() { docker run --rm --network none -v "$1:/app:ro" -v "$HERE/cboms:/out" "$NEW" --include-crypto --spec-version 1.7 -o "/out/$2" /app > "$HERE/work/$2.log" 2>&1; }
ck3() { docker run --rm --network none -v "$CBOMKIT:/ck:ro" -v "$1:/scan:ro" -v "$HERE/cboms:/out" --entrypoint /ck/bin/cbomkit "$NEW" scan dir /scan -o "/out/$2" > "$HERE/work/$2.log" 2>&1; }
theia() { docker run --rm --network none -v "$1:/scan:ro" "$THEIA" dir /scan > "cboms/$2" 2> "work/$2.log"; }
rm -rf cboms && mkdir -p cboms work
for d in cases files; do release "$HERE/$d" $d-13.9.0.json; master "$HERE/$d" $d-$SOURCE.json; newrel "$HERE/$d" $d-13.12.0.json; theia "$HERE/$d" $d-theia.json; ck3 "$HERE/$d" $d-cbomkit3.json; done
rm -f cboms/*.atom cboms/*.slices.json cboms/*.slices.*.json

# Each case alone: a CBOM per case folder, so an entry's role fields come from that file only
# (in one CBOM of the whole tree, an algorithm is one entry and its cryptoFunctions are the union of every file).
mkdir -p cboms/one work/one
docker run --rm --network none -v "$HERE/cases:/app:ro" -v "$HERE/cboms/one:/out" --entrypoint sh "$IMG" -c \
  'for d in /app/c*/; do c=$(basename $d); cdxgen --include-crypto --spec-version 1.7 -o /out/$c-13.9.0.json $d > /dev/null 2>&1; done'
docker run --rm --network none -v "$CDXGEN:/opt/cdxgen-src:ro" -v "$HERE/cases:/app:ro" -v "$HERE/cboms/one:/out" --entrypoint sh "$IMG" -c \
  "for d in /app/c*/; do c=\$(basename \$d); node /opt/cdxgen-src/bin/cdxgen.js --include-crypto --spec-version 1.7 --no-progress --color never -o /out/\$c-$SOURCE.json \$d > /dev/null 2>&1; done"
docker run --rm --network none -v "$HERE/cases:/app:ro" -v "$HERE/cboms/one:/out" --entrypoint sh "$NEW" -c \
  'for d in /app/c*/; do c=$(basename $d); cdxgen --include-crypto --spec-version 1.7 -o /out/$c-13.12.0.json $d > /dev/null 2>&1; done'
for d in cases/c*/; do c=$(basename "$d"); if ls "$d" | grep -qv '^case.js$'; then theia "$HERE/$d" "one/$c-theia.json"; ck3 "$HERE/$d" "one/$c-cbomkit3.json"; fi; done
rm -f cboms/one/*.atom cboms/one/*.slices.json cboms/one/*.slices.*.json
