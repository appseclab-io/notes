#!/bin/sh
# Writes the grid, runs every file (with its main called both ways) and
# measures which key each operation used, checks that measure with a second
# oracle that never exports a key, scans the files with cdxgen 13.9.0 and with
# the cdxgen source at two commits (the merge of pull request 4922, which
# added key entries, and master on the day of the run; neither is in a
# release), compares what the CBOMs say about each key with what was
# measured, and runs the TLS case. Every container runs with the network off;
# the scanned folder is mounted read-only.
#
# Run it from this folder:
#   sh run.sh /path/to/cdxgen > results.txt 2>&1
# The path is a git clone of https://github.com/cdxgen/cdxgen that has both
# commits below (a shallow fetch of each is enough). It needs Docker, jq, git,
# the image of cdxgen 13.9.0 and the lab of note 011 beside this one: the
# source runs inside the image by that lab's merged-fix/run.sh. It also writes
# cases/, manifest.json, fixtures/ (git-ignored), oracle.json and cboms/.
set -u

IMG=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
PR4922=da62d8ccc6765a4a9ba16ed25313689506b00397
MASTER=2547b2e7403fa3f5d970b8d6d65c1b18f50b086f
HERE=$(pwd)
NOTE011="$HERE/../011-what-is-a-cbom"
CDXGEN=${1:-}
WORK="$HERE/work"

if [ -z "$CDXGEN" ] || ! git -C "$CDXGEN" cat-file -e "$PR4922^{commit}" 2>/dev/null || ! git -C "$CDXGEN" cat-file -e "$MASTER^{commit}" 2>/dev/null; then
  echo "usage: sh run.sh /path/to/cdxgen   (a git clone of cdxgen with commits $PR4922 and $MASTER)"
  exit 1
fi

step() {
  echo
  echo "== $1"
}

# node_in_image <arguments>: the Node.js of the image, in this folder
node_in_image() {
  docker run --rm --network none -v "$HERE:/lab" -w /lab --entrypoint node "$IMG" "$@"
}

counts() {
  jq -r '"  \(input_filename | split("/") | last): \([.components[] | select(.type == "cryptographic-asset") | .cryptoProperties.assetType] | group_by(.) | map("\(.[0]) \(length)") | join(", "))"' "$1"
}

step "versions"
docker run --rm --network none --entrypoint node "$IMG" -e 'console.log(`Node.js ${process.version}, OpenSSL ${process.versions.openssl}`)'
echo "image $IMG"
echo "cdxgen source: $PR4922 (merge of pull request 4922), $MASTER (master)"

step "the grid: 9 ways a key gets its value x 6 things done with it x 2 cadences x 2 kinds of key"
node_in_image generate.mjs || exit 1

step "the stored values some files read (new random values, git-ignored)"
node_in_image make-fixtures.mjs || exit 1

step "the oracle: every file run, the keys its operations used, counted"
node_in_image oracle.mjs || exit 1

step "the oracle checked: a second one that compares outputs and never exports a key"
node_in_image cross-check.mjs || exit 1

step "scans"
rm -rf "$WORK" "$HERE/cboms"
mkdir -p "$WORK" "$HERE/cboms"
docker run --rm --network none -v "$HERE/cases:/app:ro" -v "$HERE/cboms:/out" "$IMG" \
  --include-crypto --spec-version 1.7 -o /out/cbom-13.9.0.json /app > "$WORK/scan-13.9.0.log" 2>&1
echo "13.9.0 exit $?"
for sha in "$PR4922" "$MASTER"; do
  short=$(printf '%.7s' "$sha")
  mkdir -p "$WORK/src-$short"
  git -C "$CDXGEN" archive "$sha" | tar -x -C "$WORK/src-$short" || exit 1
  docker run --rm --network none -v "$WORK/src-$short:/src:ro" -v "$HERE/cases:/app:ro" -v "$HERE/cboms:/out" \
    -v "$NOTE011/merged-fix:/merged-fix:ro" --entrypoint sh "$IMG" /merged-fix/run.sh "/out/cbom-$short.json" > "$WORK/scan-$short.log" 2>&1
  echo "$short exit $?"
done
# The scanner leaves its working files beside the output. They are not kept.
rm -f "$HERE"/cboms/*.atom "$HERE"/cboms/*.slices.json
echo "cryptographic entries by asset type:"
for cbom in "$HERE"/cboms/cbom-13.9.0.json "$HERE"/cboms/cbom-da62d8c.json "$HERE"/cboms/cbom-2547b2e.json; do
  counts "$cbom"
done

step "readings: the CBOM of master, compared with the other two"
node_in_image score.mjs cboms/cbom-2547b2e.json cboms/cbom-da62d8c.json cboms/cbom-13.9.0.json || exit 1

step "TLS 1.3 key shares on the loopback interface"
docker run --rm --network none -v "$HERE:/lab:ro" -w /lab --entrypoint node "$IMG" tls/replay.mjs || exit 1
