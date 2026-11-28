#!/bin/sh
# Runs every step of the lab with the cdxgen 13.9.0 image and prints what each
# step gives. Every container runs with the network off, and the folders that are
# scanned are mounted read-only.
#
# Run it from this folder: sh run.sh > results.txt 2>&1
# It needs Docker and jq, and the labs of notes 011 and 013 beside this folder.
set -u

IMG=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
HERE=$(pwd)
APP="$HERE/../011-what-is-a-cbom/app"
PROBE="$HERE/../011-what-is-a-cbom/probe"
JAVA="$HERE/../013-what-a-cbom-reads-in-java/cbom-sonar-probe.json"

step() {
  echo
  echo "== $1"
}

# The scanner leaves its working files beside the output. They are not kept.
clean() {
  rm -f "$HERE"/js-app.atom "$HERE"/js-callsites.slices.json "$HERE"/js-reachables.slices.json "$HERE"/js-usages.slices.json
}

scan() {
  echo "\$ cdxgen --include-crypto --spec-version 1.7 -o $2 $(basename "$1")"
  docker run --rm --network none -v "$1:/app:ro" -v "$HERE:/out" "$IMG" \
    --include-crypto --spec-version 1.7 -o "/out/$2" /app
}

# One line per source location. `primitive` is the field of the schema;
# the last column is the label the scanner keeps in a property of its own.
entries() {
  echo "\$ entries of $1: source location, name, type, primitive, the scanner's own label"
  jq -r '.components[] | select(.type == "cryptographic-asset") | . as $c | .properties[] | select(.name == "cdx:crypto:sourceLocation") | "\(.value)\t\($c.name)\t\($c.cryptoProperties.assetType)\t\($c.cryptoProperties.algorithmProperties.primitive // "no primitive")\t\([$c.properties[] | select(.name == "cdx:crypto:primitive") | .value] | join(", "))"' "$1" | sort
  jq -r '[.components[] | select(.type == "cryptographic-asset")] | "asset types: \([.[] | .cryptoProperties.assetType] | group_by(.) | map("\(.[0]) \(length)") | join(", ")); entries with no primitive: \([.[] | select(.cryptoProperties.algorithmProperties.primitive == null)] | length) of \(length)"' "$1"
}

# Our scripts run inside the same image, with the parser the image already has.
ours() {
  echo "\$ node $*"
  docker run --rm --network none -v "$HERE:/lab" -v "$APP:/app:ro" --entrypoint sh "$IMG" -c '
    mkdir -p /tmp/t && cp /lab/key-entries.mjs /lab/clocks.mjs /tmp/t/ &&
    ln -s /opt/cdxgen/node_modules /tmp/t/node_modules && cd /lab && script=$1 && shift &&
    node "/tmp/t/$script" "$@"' sh "$@"
}

validate() {
  printf '%s: ' "$1"
  docker run --rm --network none --entrypoint cdx-validate -v "$HERE:/out:ro" "$IMG" \
    -i "/out/$1" --no-deep --strict 2>/dev/null | grep -m1 -o -E 'schemaValid=[a-z]+|Schema validation failed'
}

step "Versions"
date -u '+Run on %d %b %Y, %H:%M UTC'
docker image inspect "$IMG" --format 'image {{index .RepoDigests 0}}'
docker run --rm --network none --entrypoint sh "$IMG" -c 'echo "cdxgen $(node -p "require(\"/opt/cdxgen/package.json\").version"), Node.js $(node --version)"'
docker version --format 'Docker {{.Server.Version}}'

step "1. The app of note 011"
scan "$APP" cbom-app.json
clean
entries cbom-app.json

step "2. The 32 calls of note 011's probe"
scan "$PROBE" cbom-probe.json
clean
entries cbom-probe.json

step "3. Twenty ways a private key gets its value"
scan "$HERE/keys" cbom-keys.json
entries cbom-keys.json
echo "\$ case 03 in the working file the scanner leaves (js-usages.slices.json)"
jq -r '.objectSlices[] | select(.fileName == "03-ecdh-file.js") | .usages[] | select(.targetObj.name == "privateKey" or .targetObj.name == "ecdh") | "\(.targetObj.name): defined by \(.definedBy.name) at line \(.definedBy.lineNumber); then \([(.invokedCalls + .argToCalls)[] | "\(.callName) at line \(.lineNumber)"] | join(", "))"' "$HERE/js-usages.slices.json"
clean

step "4. The same twenty with the image's cbom shortcut"
echo "\$ cbom --no-include-formulation --spec-version 1.7 -o cbom-keys-deep.json keys"
docker run --rm --network none -v "$HERE/keys:/app:ro" -v "$HERE:/out" --entrypoint cbom "$IMG" \
  --no-include-formulation --spec-version 1.7 -o /out/cbom-keys-deep.json /app 2>&1 | grep -E 'cryptographic-asset|created successfully'
jq -r '"asset types: \([.components[] | select(.type == "cryptographic-asset") | .cryptoProperties.assetType] | group_by(.) | map("\(.[0]) \(length)") | join(", "))"' cbom-keys-deep.json
rm -f "$HERE/cbom-keys-deep.json"
clean

step "5. The two clocks, read from the primitive field"
ours clocks.mjs cases.json cbom-keys.json

step "6. Our trial: one key entry per key, on the 20 cases"
ours key-entries.mjs keys cbom-keys.json cbom-keys-with-key-entries.json cases.json

step "7. Our trial on the app of note 011, with the other side's key"
ours key-entries.mjs /app cbom-app.json cbom-app-with-key-entries.json --peers

step "8. Four pairs of keys"
scan "$HERE/pairs" cbom-pairs.json
clean
entries cbom-pairs.json
ours key-entries.mjs pairs cbom-pairs.json cbom-pairs-with-key-entries.json --peers

step "9. Control: the origin written as a field of the key entry"
ours key-entries.mjs keys cbom-keys.json control-origin-as-field.json --origin-as-field | tail -1

step "10. Schema check of every file"
for file in cbom-app.json cbom-probe.json cbom-keys.json cbom-pairs.json cbom-keys-with-key-entries.json cbom-app-with-key-entries.json cbom-pairs-with-key-entries.json control-origin-as-field.json; do
  validate "$file"
done

step "11. ECDH and ML-KEM, run and then scanned"
echo "\$ node migration/run.js"
docker run --rm --network none -v "$HERE/migration:/app:ro" --entrypoint node "$IMG" /app/run.js
scan "$HERE/migration" cbom-migration.json
clean
entries cbom-migration.json
validate cbom-migration.json

step "12. The key entries of a Java scanner: the plugin's file from note 013"
jq -r '"CycloneDX \(.specVersion), \(.components | length) components: \([.components[] | .cryptoProperties.assetType] | group_by(.) | map("\(.[0]) \(length)") | join(", "))"' "$JAVA"
jq -r '[.components[] | select(.cryptoProperties.assetType == "related-crypto-material") | .cryptoProperties.relatedCryptoMaterialProperties] | "types of the key material: \(group_by(.type) | map("\(.[0].type) \(length)") | join(", "))", "fields filled: \(map(keys | join(" + ")) | group_by(.) | map("\(.[0]) in \(length)") | join(", "))"' "$JAVA"
echo "links in dependencies, from the type of one entry to the type of the entry it depends on:"
jq -r '(.components | map({key: .["bom-ref"], value: .cryptoProperties.assetType}) | from_entries) as $type | [.dependencies[] | .ref as $from | (.dependsOn // [])[] | "\($type[$from] // "the scanned project") -> \($type[.] // "the scanned project")"] | group_by(.) | map("  \(.[0]): \(length)") | .[]' "$JAVA"
echo "one of them, as written:"
jq -c '[.components[] | select(.cryptoProperties.assetType == "related-crypto-material" and (.evidence.occurrences[0].additionalContext | test("KeyPairGenerator")))][0] | {name: (.name | split("@")[0]), cryptoProperties, occurrence: (.evidence.occurrences[0] | {location: (.location | split("/") | last), line, additionalContext})}' "$JAVA"
