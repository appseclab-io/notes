#!/bin/sh
# Scans the two folders of cases with the cdxgen 13.9.0 image and prints, for
# each call, the entry the scanner wrote. Then adds the key entries of our trial
# to the second file. Every container runs with the network off, and the scanned
# folders are mounted read-only.
#
# Run it from this folder: sh run.sh > results.txt 2>&1
# It needs Docker and jq.
set -u

IMG=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
HERE=$(pwd)

scan() {
  echo
  echo "== $1"
  echo "\$ cdxgen --include-crypto --spec-version 1.7 -o cbom-$1.json $1"
  docker run --rm --network none -v "$HERE/$1:/app:ro" -v "$HERE:/out" "$IMG" \
    --include-crypto --spec-version 1.7 -o "/out/cbom-$1.json" /app 2>&1 | grep -E 'cryptographic-asset|created successfully'
  echo "source location, name, primitive (the field of the schema), cdx:crypto:primitive (the scanner's property), cdx:crypto:sourceType"
  jq -r '.components[] | select(.type == "cryptographic-asset") | . as $c | .properties[] | select(.name == "cdx:crypto:sourceLocation") | "\(.value)\t\($c.name)\t\($c.cryptoProperties.algorithmProperties.primitive // "none")\t\([$c.properties[] | select(.name == "cdx:crypto:primitive") | .value] | join(", "))\t\([$c.properties[] | select(.name == "cdx:crypto:sourceType") | .value] | join(", "))"' "cbom-$1.json" | sort
  jq -r '[.components[] | select(.type == "cryptographic-asset")] | "asset types: \([.[] | .cryptoProperties.assetType] | group_by(.) | map("\(.[0]) \(length)") | join(", ")); with no primitive: \([.[] | select(.cryptoProperties.algorithmProperties.primitive == null)] | length) of \(length); with cryptoFunctions: \([.[] | select(.cryptoProperties.algorithmProperties.cryptoFunctions != null)] | length)"' "cbom-$1.json"
  jq -r '"items of dependencies that name a cryptographic asset: \([.dependencies[]? | select((.ref | startswith("crypto/")) or ((.dependsOn // []) | any(startswith("crypto/"))) or ((.provides // []) | any(startswith("crypto/"))))] | length)"' "cbom-$1.json"
  printf 'schema check: '
  docker run --rm --network none --entrypoint cdx-validate -v "$HERE:/out:ro" "$IMG" \
    -i "/out/cbom-$1.json" --no-deep --strict 2>/dev/null | grep -m1 -o -E 'schemaValid=[a-z]+|Schema validation failed'
}

# The scanner leaves its working files beside the output. They are not kept.
clean() {
  rm -f "$HERE"/js-app.atom "$HERE"/js-callsites.slices.json "$HERE"/js-reachables.slices.json "$HERE"/js-usages.slices.json
}

echo "== Versions"
date -u '+Run on %d %b %Y, %H:%M UTC'
docker image inspect "$IMG" --format 'image {{index .RepoDigests 0}}'
docker run --rm --network none --entrypoint sh "$IMG" -c 'echo "cdxgen $(node -p "require(\"/opt/cdxgen/package.json\").version"), Node.js $(node --version)"'

scan primitive
clean
scan key-origin
echo "\$ load.js in the working file the scanner leaves (js-usages.slices.json)"
jq -r '.objectSlices[] | select(.fileName == "load.js") | .usages[] | select(.targetObj.name == "privateKey" or .targetObj.name == "ecdh") | "\(.targetObj.name): defined by \(.definedBy.name) at line \(.definedBy.lineNumber); then \([(.invokedCalls + .argToCalls)[] | "\(.callName) at line \(.lineNumber)"] | join(", "))"' "$HERE/js-usages.slices.json"
clean

echo
echo "== key-origin, with the key entries of our trial (../../key-entries.mjs, not part of cdxgen)"
echo "\$ node key-entries.mjs key-origin cbom-key-origin.json cbom-key-origin-with-key-entries.json"
docker run --rm --network none -v "$HERE/../..:/lab:ro" -v "$HERE:/out" --entrypoint sh "$IMG" -c '
  mkdir -p /tmp/t && cp /lab/key-entries.mjs /tmp/t/ && ln -s /opt/cdxgen/node_modules /tmp/t/node_modules &&
  cd /out && node /tmp/t/key-entries.mjs key-origin cbom-key-origin.json cbom-key-origin-with-key-entries.json'
printf 'schema check: '
docker run --rm --network none --entrypoint cdx-validate -v "$HERE:/out:ro" "$IMG" \
  -i /out/cbom-key-origin-with-key-entries.json --no-deep --strict 2>/dev/null | grep -m1 -o -E 'schemaValid=[a-z]+|Schema validation failed'
