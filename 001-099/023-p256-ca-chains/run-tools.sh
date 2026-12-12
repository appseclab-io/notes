#!/bin/sh
# Scans each repos/<naming>/<format> with cdxgen 13.9.0, the cdxgen master (commit SOURCE)
# and CBOMkit-theia (also repos/stress/*; ONLY=pattern limits the run), with the network off. Usage: sh run-tools.sh /path/to/cdxgen-checkout
HERE=$(cd "$(dirname "$0")" && pwd); cd "$HERE" || exit 1
CDXGEN=$1
SOURCE=0f63d0f82
IMG=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
THEIA=ghcr.io/cbomkit/cbomkit-theia@sha256:a8ff14d704bee22b3b870555c9178ca82d2318320e5ed759ebfd8e30b6fa6981
mkdir -p cboms work/logs
[ "$(git -C "$CDXGEN" rev-parse --short=9 HEAD)" = "$SOURCE" ] || { echo "cdxgen checkout is not $SOURCE"; exit 1; }
for t in named-pem named-der named-bundle named-p12 neutral-pem neutral-der neutral-bundle neutral-p12 stress-noroot stress-rollover stress-noaki stress-samename stress-container; do
  [ -n "$ONLY" ] && case "$t" in $ONLY) ;; *) continue;; esac
  R="$HERE/repos/$(echo $t | sed 's|-|/|')"
  docker run --rm --network none -v "$R:/app:ro" -v "$HERE/cboms:/out" "$IMG" \
    --include-crypto --spec-version 1.7 -o "/out/release-$t.json" /app > "work/logs/release-$t.log" 2>&1
  docker run --rm --network none -v "$CDXGEN:/opt/cdxgen-src:ro" -v "$R:/app:ro" -v "$HERE/cboms:/out" --entrypoint node "$IMG" \
    /opt/cdxgen-src/bin/cdxgen.js --include-crypto --spec-version 1.7 --no-progress --color never -o "/out/master-$t.json" /app > "work/logs/master-$t.log" 2>&1
  docker run --rm --network none -v "$R:/scan:ro" "$THEIA" dir /scan > "cboms/theia-$t.json" 2> "work/logs/theia-$t.log"
  echo "$t done"
done
