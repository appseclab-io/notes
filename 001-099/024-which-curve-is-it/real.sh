#!/bin/sh
# Part 2: OpenSSH, HashiCorp Vault and certbot, each a shallow clone of its default branch, scanned
# by the same three scanners as run.sh, with the network off. The CBOMs stay outside this folder
# (Vault's are 2.4 MB each); real.mjs counts what they say of elliptic curves.
#   sh real.sh /path/to/cdxgen /path/to/clones > results-real.txt 2>&1
# /path/to/clones holds openssh-portable, vault and certbot (git clone --depth 1).
set -u
IMG=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
THEIA=ghcr.io/cbomkit/cbomkit-theia@sha256:a8ff14d704bee22b3b870555c9178ca82d2318320e5ed759ebfd8e30b6fa6981
CDXGEN=$1
CLONES=$2
HERE=$(pwd)
OUT=$CLONES/out
mkdir -p "$OUT"
date -u '+Run on %d %b %Y, %H:%M UTC'
for p in openssh-portable vault certbot; do
  git -C "$CLONES/$p" log -1 --date=format:'%d %b %Y' --format="$p: commit %h of %cd"
  docker run --rm --network none -v "$CLONES/$p:/app:ro" -v "$OUT:/out" "$IMG" --include-crypto --spec-version 1.7 -o "/out/$p-13.9.0.json" /app > "$OUT/$p-13.9.0.log" 2>&1
  docker run --rm --network none -v "$CDXGEN:/opt/cdxgen-src:ro" -v "$CLONES/$p:/app:ro" -v "$OUT:/out" --entrypoint node "$IMG" /opt/cdxgen-src/bin/cdxgen.js --include-crypto --spec-version 1.7 --no-progress --color never -o "/out/$p-cdb9f7ae7.json" /app > "$OUT/$p-cdb9f7ae7.log" 2>&1
  docker run --rm --network none -v "$CLONES/$p:/scan:ro" "$THEIA" dir /scan > "$OUT/$p-theia.json" 2> "$OUT/$p-theia.log"
done
rm -f "$OUT"/*.slices.json "$OUT"/*.atom
echo
node "$HERE/real.mjs" "$OUT"/*-13.9.0.json "$OUT"/*-cdb9f7ae7.json "$OUT"/*-theia.json
