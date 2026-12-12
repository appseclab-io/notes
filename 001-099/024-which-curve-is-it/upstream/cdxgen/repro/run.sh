#!/bin/sh
# Scans this folder with cdxgen 13.9.0 and with a cdxgen checkout (its master), network off,
# and prints the elliptic-curve entries of each file.
#   sh run.sh /path/to/cdxgen-checkout
IMG=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
mkdir -p out
docker run --rm --network none -v "$PWD:/app:ro" -v "$PWD/out:/out" "$IMG" --include-crypto --spec-version 1.7 -o /out/13.9.0.json /app > /dev/null 2>&1
docker run --rm --network none -v "$1:/opt/cdxgen-src:ro" -v "$PWD:/app:ro" -v "$PWD/out:/out" --entrypoint node "$IMG" /opt/cdxgen-src/bin/cdxgen.js --include-crypto --spec-version 1.7 --no-progress --color never -o /out/master.json /app > /dev/null 2>&1
for v in 13.9.0 master; do
  echo "== $v"
  jq -r '.components[] | select(.cryptoProperties.assetType == "algorithm") | [.name, (.cryptoProperties.algorithmProperties.ellipticCurve // "no ellipticCurve"), ([.properties[]? | select(.name == "cdx:crypto:sourceLocation") | .value] | join(" "))] | @tsv' "out/$v.json" | sort
done
