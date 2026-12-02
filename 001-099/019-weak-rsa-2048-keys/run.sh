#!/bin/sh
# Six RSA-2048 public keys of ours, five of them weak in four ways, each in a file of
# its own and inside a certificate, each used by the same line of Node.js. Shows that
# each weak property opens a key from the public key alone (for an exponent of 3, a
# secret sealed with no padding), then asks a CBOM what it records about each key,
# with cdxgen 13.9.0 and with the source of the fix merged after that release. Last,
# twelve certificates, each with a fresh key and a public exponent of a chosen size,
# find where that size alone makes a certificate leave the CBOM.
#
# Run it from this folder:
#   sh run.sh /path/to/cdxgen > results.txt 2>&1
# The path is a checkout of https://github.com/cdxgen/cdxgen at the commit named
# below as MERGED. Without it the merged fix is left out. It needs Docker, jq, and
# Python 3 with the package cryptography, and the lab of note 011 beside this
# folder. Every container runs with the network off, and the scanned folders are
# mounted read-only. No private key is written to disk: only public keys and
# certificates, in uses/keys/ and exponents/certs/, which git ignores.
set -u

IMG=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
MERGED=da62d8ccc6765a4a9ba16ed25313689506b00397
SIZES='17 31 32 33 62 63 64 65 66 128 512 2045'

HERE=$(pwd)
NOTE011="$HERE/../011-what-is-a-cbom"
CDXGEN=${1:-}
SETS=release
if [ -n "$CDXGEN" ] && [ "$(git -C "$CDXGEN" rev-parse HEAD 2>/dev/null)" = "$MERGED" ]; then
  SETS='release merged'
fi

step() {
  echo
  echo "== $1"
}

# Our scripts run inside the scanner's image, on its Node.js, with the network off.
ours() {
  echo "\$ node $*"
  docker run --rm --network none -v "$HERE:/lab:ro" -w /lab --entrypoint node "$IMG" "$@"
}

# The scanner leaves its working files beside the output. They are not kept.
clean() {
  rm -f "$HERE"/js-app.atom "$HERE"/js-callsites.slices.json "$HERE"/js-reachables.slices.json "$HERE"/js-usages.slices.json
}

# scan <release|merged> <folder to scan> <output>
scan() {
  if [ "$1" = release ]; then
    docker run --rm --network none -v "$2:/app:ro" -v "$HERE:/out" "$IMG" \
      --include-crypto --spec-version 1.7 -o "/out/$3" /app > /dev/null 2>&1
  else
    docker run --rm --network none -v "$CDXGEN:/src:ro" -v "$2:/app:ro" -v "$HERE:/out" \
      -v "$NOTE011/merged-fix:/merged-fix:ro" --entrypoint sh "$IMG" /merged-fix/run.sh "/out/$3" 2>&1 \
      | grep -E 'The image has|Every dependency'
  fi
  clean
  jq -r '"\(input_filename | split("/") | last): \(.components | length) entries, \([.components[] | select(.type == "cryptographic-asset")] | length) of them cryptographic"' "$HERE/$3"
}

validate() {
  printf '%s: ' "$1"
  docker run --rm --network none --entrypoint cdx-validate -v "$HERE:/out:ro" "$IMG" \
    -i "/out/$1" --no-deep --strict 2>/dev/null | grep -m1 -o -E 'schemaValid=[a-z]+|Schema validation failed'
}

step "Versions"
date -u '+Run on %d %b %Y, %H:%M UTC'
docker image inspect "$IMG" --format 'image {{index .RepoDigests 0}}'
docker run --rm --network none --entrypoint sh "$IMG" -c 'echo "cdxgen $(node -p "require(\"/opt/cdxgen/package.json\").version"), Node.js $(node --version), OpenSSL $(node -p process.versions.openssl)"'
docker run --rm --network none --entrypoint sh "$IMG" -c 'd=$(find /opt/cdxgen/node_modules/.pnpm -maxdepth 1 -name "@cdxgen+cdxgen-plugins-bin-linux-arm64@*" | head -1); s=$(find "$d" -name "sbom-trustinspector-postbuild.cdx.json" | head -1); echo "certificate plugin: trustinspector, from ${d##*/}, built with $(grep -m1 -o -E "go1\.[0-9]+(\.[0-9]+)?" "$s")"'
python3 -I -c "import sys, cryptography; from cryptography.hazmat.backends.openssl import backend; print('Python', sys.version.split()[0] + ', cryptography', cryptography.__version__ + ',', backend.openssl_version_text())"
docker version --format 'Docker {{.Server.Version}}'
jq --version

step "1. The six public keys, new on every run, each as a file of its own and inside a certificate; each weak property checked on the values the key was built from"
echo "\$ python3 make-keys.py"
python3 -I make-keys.py

step "2. Three weak properties open a key from its public key alone, and an exponent of 3 a secret sealed with no padding; a key as OpenSSL makes it stays shut"
echo "(opens.py builds its own keys, one of each kind, in memory, and writes nothing)"
echo "\$ python3 opens.py"
python3 -I opens.py

step "3. Each use run once and checked with code of our own, and what Node.js reads from each key"
ours run-uses.js

step "4. The scan with the release, cdxgen 13.9.0"
echo "\$ cdxgen --include-crypto --spec-version 1.7 -o cbom-release.json uses"
scan release "$HERE/uses" cbom-release.json

step "5. What the CBOM of the release records, key by key"
ours read-cbom.mjs cbom-release.json

if [ "$SETS" != release ]; then
  step "6. The fix merged after the release: the source of pull request 4922, run before any release has it"
  git -C "$CDXGEN" log -1 --date=format:'%d %b %Y' --format='cdxgen source: commit %h of %cd, %s' "$MERGED"
  echo "\$ node bin/cdxgen.js --include-crypto --spec-version 1.7 -o cbom-merged.json uses   (that source, inside the image of 13.9.0, with its dependencies)"
  scan merged "$HERE/uses" cbom-merged.json

  step "7. What the CBOM of the merged fix records, key by key"
  ours read-cbom.mjs cbom-merged.json
else
  echo
  echo "No checkout of cdxgen at commit $MERGED was given: the merged fix was not run."
fi

step "8. Twelve certificates, each with a fresh key and a public exponent of a chosen size"
echo "\$ python3 make-exponents.py"
python3 -I make-exponents.py
for set in $SETS; do
  echo
  echo "with the $set:"
  scan "$set" "$HERE/exponents/certs" "cbom-exponents-$set.json"
  for bits in $SIZES; do
    listed=$(jq -r --arg n "e $bits bits" '[.components[] | select(.cryptoProperties.assetType == "certificate" and .name == $n)] | length' "$HERE/cbom-exponents-$set.json")
    printf '  public exponent %4s bits: %s\n' "$bits" "$([ "$listed" -gt 0 ] && echo listed || echo 'NOT LISTED')"
  done
done
# The same verdicts as a table, one row per certificate, for whoever wants them as data.
sh "$HERE/exponents-csv.sh" $SIZES > "$HERE/exponents.csv"

step "9. What the scan says about the certificates it leaves out: the release in debug mode"
echo "\$ CDXGEN_DEBUG_MODE=debug cdxgen --include-crypto --spec-version 1.7 exponents/certs"
mkdir -p "$HERE/work"
docker run --rm --network none -e CDXGEN_DEBUG_MODE=debug -v "$HERE/exponents/certs:/app:ro" -v "$HERE/work:/out" "$IMG" \
  --include-crypto --spec-version 1.7 -o /out/debug.json /app > "$HERE/work/debug.log" 2>&1
# The output ends with a table whose cells wrap; activities.awk joins each activity on one line.
awk -F'|' -f "$HERE/activities.awk" "$HERE/work/debug.log" > "$HERE/work/activities.tsv"
echo "activities in the summary: $(grep -o -E '[0-9]+ completed +[0-9]+ blocked +[0-9]+ failed' "$HERE/work/debug.log" | tr -s ' ')"
echo "the search for key and certificate files: $(grep 'p12,jks' "$HERE/work/activities.tsv" | grep -o -E 'matched [0-9]+ path\(s\)')"
grep 'trustinspector' "$HERE/work/activities.tsv" | awk -F'\t' '{n = split($4, part, "/"); print "the certificate plugin: " $3 " " part[n] " -> " $5}'
awk -F'\t' '$5 == "failed" {print "failed: " $2 " " $3 " " $4}' "$HERE/work/activities.tsv"
echo "lines of the output that name any of the twelve files, listed or not: $(grep -c -E 'e-[0-9]{4}' "$HERE/work/debug.log") of $(wc -l < "$HERE/work/debug.log" | tr -d ' ')"
rm -rf "$HERE/work"

step "10. The JavaScript reader that ships in cdxgen, given the same twelve certificates"
echo "(the file is the same in 13.9.0 and in the merged fix; this runs the one in the image)"
echo "\$ node js-parser.mjs /opt/cdxgen/lib/inventory/certificates.js exponents/certs"
docker run --rm --network none -v "$HERE:/lab:ro" -w /lab --entrypoint node "$IMG" js-parser.mjs /opt/cdxgen/lib/inventory/certificates.js exponents/certs

step "11. What CycloneDX 1.7 has room for, from the schema in the image"
echo "\$ node schema.mjs /opt/cdxgen/data/bom-1.7.schema.json"
docker run --rm --network none -v "$HERE:/lab:ro" -w /lab --entrypoint node "$IMG" schema.mjs /opt/cdxgen/data/bom-1.7.schema.json

step "12. Schema check of the files"
for set in $SETS; do
  validate "cbom-$set.json"
  validate "cbom-exponents-$set.json"
done
