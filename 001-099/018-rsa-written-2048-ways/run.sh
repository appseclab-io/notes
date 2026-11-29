#!/bin/sh
# Runs every stress case once and checks what it did, then scans cases/ with cdxgen
# 13.9.0 and with the cdxgen source at the commit named below as SOURCE (the merge
# of pull request 4922, in no release on the day of the run), and prints what each
# scan says of each case. Every container runs with the network off, and the
# scanned folder is mounted read-only.
#
# Run it from this folder, after `npm ci --ignore-scripts` in cases/:
#   sh run.sh /path/to/cdxgen > results.txt 2>&1
# The path is a checkout of https://github.com/cdxgen/cdxgen at SOURCE. It needs
# Docker, jq and git, and the lab of note 011 beside this one: the source runs
# inside the image by that lab's merged-fix/run.sh. It also writes
# verdicts.csv, one line per case.
set -u

IMG=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
SOURCE=da62d8ccc6765a4a9ba16ed25313689506b00397
SHORT=$(printf '%.7s' "$SOURCE")
HERE=$(pwd)
NOTE011="$HERE/../011-what-is-a-cbom"
CDXGEN=${1:-}
WORK="$HERE/work"

if [ -z "$CDXGEN" ] || [ "$(git -C "$CDXGEN" rev-parse HEAD 2>/dev/null)" != "$SOURCE" ]; then
  echo "usage: sh run.sh /path/to/cdxgen   (a checkout of cdxgen at commit $SOURCE)"
  exit 1
fi
if [ ! -d "$HERE/cases/node_modules/jose" ]; then
  echo "run \`npm ci --ignore-scripts\` in cases/ first: the token cases call two libraries"
  exit 1
fi

step() {
  echo
  echo "== $1"
}

# The scanner leaves its working files beside the output. They are not kept.
clean() {
  rm -f "$HERE"/js-app.atom "$HERE"/js-callsites.slices.json "$HERE"/js-reachables.slices.json "$HERE"/js-usages.slices.json \
    "$WORK"/js-app.atom "$WORK"/js-callsites.slices.json "$WORK"/js-reachables.slices.json "$WORK"/js-usages.slices.json
}

counts() {
  jq -r '"\(input_filename | split("/") | last): cryptographic entries by asset type: \([.components[] | select(.type == "cryptographic-asset") | .cryptoProperties.assetType] | group_by(.) | map("\(.[0]) \(length)") | join(", "))"' "$1"
}

# merged <folder to scan> <folder for the output> <output> [more arguments of docker run]
merged() {
  scanned=$1
  folder=$2
  output=$3
  shift 3
  docker run --rm --network none -v "$CDXGEN:/src:ro" -v "$scanned:/app:ro" -v "$folder:/out" \
    -v "$NOTE011/merged-fix:/merged-fix:ro" "$@" --entrypoint sh "$IMG" /merged-fix/run.sh "/out/$output"
}

# single <case>: the entries the source writes for one case scanned alone, with the files it reads
single() {
  rm -rf "$WORK/one" && mkdir -p "$WORK/one"
  cp "$HERE/cases/$1" "$WORK/one/"
  cp "$HERE/cases/package.json" "$HERE/cases/package-lock.json" "$WORK/one/"
  for shared in settings.js settings.mjs settings.json; do
    [ -f "$(dirname "$HERE/cases/$1")/$shared" ] && cp "$(dirname "$HERE/cases/$1")/$shared" "$WORK/one/"
  done
  merged "$WORK/one" "$WORK" one.json > /dev/null 2>&1
  clean
  printf '%s alone: %s\n' "$1" "$(jq -r --arg file "$(basename "$1")" '[.components[] | select(.type == "cryptographic-asset" and .cryptoProperties.assetType == "algorithm" and any(.properties[]?; .name == "cdx:crypto:sourceLocation" and (.value | startswith($file + ":")))) | .name] | if length == 0 then "no algorithm entry" else join(", ") end' "$WORK/one.json")"
}

rm -rf "$WORK"
mkdir -p "$WORK"

step "Versions"
date -u '+Run on %d %b %Y, %H:%M UTC'
docker image inspect "$IMG" --format 'image {{index .RepoDigests 0}}'
docker run --rm --network none --entrypoint sh "$IMG" -c 'echo "cdxgen $(node -p "require(\"/opt/cdxgen/package.json\").version"), Node.js $(node --version), OpenSSL $(node -p process.versions.openssl)"'
git -C "$CDXGEN" log -1 --date=format:'%d %b %Y' --format='cdxgen source: commit %h of %cd, %s' "$SOURCE"
jq -r '"libraries of cases/: " + ([.packages | to_entries[] | select(.key | test("^node_modules/(jose|jsonwebtoken)$")) | "\(.key | split("/") | last) \(.value.version)"] | join(", "))' "$HERE/cases/package-lock.json"
jq -r '"cases/built/ was made with TypeScript \(.tools.typescript) and esbuild \(.tools.esbuild)"' "$HERE/manifest-built.json"
jq -r -s '[.[].cases[]] | "cases: \(length). In the grid: \([.[] | select(.group == "grid")] | length). Around it: \([.[] | select(.group != "grid" and .expect.rsa)] | length) more that use RSA, and \([.[] | select(.expect.rsa | not)] | length) that name RSA without using it"' "$HERE/manifest.json" "$HERE/manifest-built.json"

step "1. Every case, run once and checked with code of our own"
echo "\$ node oracle.mjs"
docker run --rm --network none -v "$HERE:/lab:ro" -w /lab --entrypoint node "$IMG" --disable-warning=MODULE_TYPELESS_PACKAGE_JSON oracle.mjs

step "2. The scans of cases/, with the libraries not installed, as a repository has it"
echo "\$ cdxgen --include-crypto --spec-version 1.7 -o cbom-stress-release.json cases   (cdxgen 13.9.0)"
start=$(date +%s)
docker run --rm --network none -v "$HERE/cases:/app:ro" -v /app/node_modules -v "$HERE:/out" "$IMG" \
  --include-crypto --spec-version 1.7 -o /out/cbom-stress-release.json /app > "$WORK/release.log" 2>&1
clean
counts cbom-stress-release.json
echo "the scan took $(( $(date +%s) - start )) seconds"
echo "\$ node bin/cdxgen.js --include-crypto --spec-version 1.7 -o cbom-stress-merged.json cases   (the source at $SHORT)"
start=$(date +%s)
merged "$HERE/cases" "$HERE" cbom-stress-merged.json -v /app/node_modules > "$WORK/merged.log" 2>&1
grep -E 'The image has|Every dependency|Not running' "$WORK/merged.log"
clean
counts cbom-stress-merged.json
echo "the scan took $(( $(date +%s) - start )) seconds"

step "3. What each scan says of each case"
echo "\$ node read-matrix.mjs cbom-stress-release.json cbom-stress-merged.json 13.9.0 $SHORT"
docker run --rm --network none -v "$HERE:/lab:ro" -w /lab --entrypoint node "$IMG" \
  read-matrix.mjs cbom-stress-release.json cbom-stress-merged.json 13.9.0 "$SHORT"
docker run --rm --network none -v "$HERE:/lab:ro" -w /lab --entrypoint node "$IMG" \
  read-matrix.mjs cbom-stress-release.json cbom-stress-merged.json 13.9.0 "$SHORT" --csv > "$HERE/verdicts.csv"
echo
echo "verdicts.csv: $(( $(wc -l < "$HERE/verdicts.csv") - 1 )) lines, one per case"

step "4. Eight cases scanned alone with the source at $SHORT, to see that the size of the folder changes nothing"
for one in grid/encrypt/control--literal.js grid/encrypt/by-name--constant.js grid/sign/kept--literal.js grid/sign/control--other-file.js grid/sign/esm-by-name--joined.mjs grid/token-encrypt/control--class-field.js padding/pkcs1-p06-under-a-name.js built/enc-b02-tsc-by-name.js; do
  single "$one"
done

step "5. A call whose name the scanner cannot read: what the debug output says of it"
rm -rf "$WORK/quiet" && mkdir -p "$WORK/quiet"
cp "$HERE/cases/package.json" "$HERE/cases/package-lock.json" "$WORK/quiet/"
cp "$HERE/cases/grid/sign/kept--literal.js" "$HERE/cases/grid/sign/control--joined.js" "$HERE/cases/grid/key-pair/control--parameter-default.js" "$WORK/quiet/"
echo "\$ CDXGEN_DEBUG_MODE=debug node bin/cdxgen.js --include-crypto --spec-version 1.7 <three cases of step 3 that have no entry>"
merged "$WORK/quiet" "$WORK" quiet.json -e CDXGEN_DEBUG_MODE=debug > "$WORK/quiet.log" 2>&1
clean
echo "cryptographic entries in the CBOM: $(jq '[.components[] | select(.type == "cryptographic-asset")] | length' "$WORK/quiet.json")"
for name in kept--literal.js control--joined.js control--parameter-default.js createSign generateKeyPairSync; do
  printf 'lines of the debug output that have "%s": %s\n' "$name" "$(grep -c -F -e "$name" "$WORK/quiet.log")"
done
echo "lines of the debug output about a skipped or unresolved name: $(grep -c -i -E 'skipped [0-9]+ detected|unresolved|could not resolve' "$WORK/quiet.log")"

rm -rf "$WORK"
