#!/bin/sh
# Scans cases/ and files/ with cdxgen 13.9.0 (its image), cdxgen master at SOURCE
# (run from a checkout, inside the same image) and CBOMkit-theia. Every container
# runs with the network off, and the scanned folder is mounted read-only. Writes
# cboms/ and work/scan/*.log.
#   sh scan.sh /path/to/cdxgen-checkout
# The checkout must be at SOURCE, with its node_modules installed (ours: a copy
# of the checkout with pnpm install run once, kept apart from the source tree).
set -u
IMG=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
THEIA=ghcr.io/cbomkit/cbomkit-theia@sha256:a8ff14d704bee22b3b870555c9178ca82d2318320e5ed759ebfd8e30b6fa6981
SOURCE=cdb9f7ae7
HERE=$(pwd)
CDXGEN=${1:?usage: sh scan.sh /path/to/cdxgen-checkout}
[ "$(git -C "$CDXGEN" rev-parse --short=9 HEAD)" = "$SOURCE" ] || { echo "the checkout is not at $SOURCE"; exit 1; }
release() { docker run --rm --network none -v "$1:/app:ro" -v "$HERE/cboms:/out" "$IMG" --include-crypto --spec-version 1.7 -o "/out/$2" /app > "$HERE/work/scan/$2.log" 2>&1; }
master() { docker run --rm --network none -v "$CDXGEN:/opt/cdxgen-src:ro" -v "$1:/app:ro" -v "$HERE/cboms:/out" --entrypoint node "$IMG" /opt/cdxgen-src/bin/cdxgen.js --include-crypto --spec-version 1.7 --no-progress --color never -o "/out/$2" /app > "$HERE/work/scan/$2.log" 2>&1; }
theia() { docker run --rm --network none -v "$1:/scan:ro" "$THEIA" dir /scan > "$HERE/cboms/$2" 2> "$HERE/work/scan/$2.log"; }
rm -rf cboms work/scan && mkdir -p cboms work/scan
for d in cases files; do
  release "$HERE/$d" "$d-13.9.0.json"
  master "$HERE/$d" "$d-$SOURCE.json"
  theia "$HERE/$d" "$d-theia.json"
done
# Two more scans, to tell where entries come from: the Java project alone, and the
# Node.js cases alone (cases/ without java/, go/ and python/).
release "$HERE/cases/java" java-13.9.0.json
master "$HERE/cases/java" "java-$SOURCE.json"
rm -rf "$HERE/work/node-only" && mkdir -p "$HERE/work/node-only"
(cd "$HERE/cases" && tar cf - --exclude ./java --exclude ./go --exclude ./python .) | (cd "$HERE/work/node-only" && tar xf -)
release "$HERE/work/node-only" cases-node-13.9.0.json
master "$HERE/work/node-only" "cases-node-$SOURCE.json"
rm -f cboms/*.atom cboms/*.slices.json
for f in cboms/*.json; do printf '%s %s components\n' "$f" "$(jq '.components | length' "$f" 2>/dev/null)"; done
