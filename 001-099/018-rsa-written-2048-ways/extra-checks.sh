#!/bin/sh
# Three checks added on review (30 Nov 2026), each on two or three files of cases/,
# run with the release and, given the path of the checkout, with the merged fix:
#   1. The file that refuses RS256 (negative/n16) scanned alone: what its RSA entry says.
#   2. The same file beside a file that signs with RS256: what the one entry they share says.
#   3. The debug output, given one file whose call is read and one whose call is not:
#      whether it names either of them.
#
# Run it from this folder:
#   sh extra-checks.sh /path/to/cdxgen > results-extra-checks.txt 2>&1
# The path is the same checkout as for run.sh. Every container runs with the network
# off, and the scanned folders are mounted read-only.
set -u

IMG=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
MERGED=da62d8ccc6765a4a9ba16ed25313689506b00397

HERE=$(pwd)
NOTE011="$HERE/../011-what-is-a-cbom"
CDXGEN=${1:-}
WORK="$HERE/work-extra"
SETS=release
if [ -n "$CDXGEN" ] && [ "$(git -C "$CDXGEN" rev-parse HEAD 2>/dev/null)" = "$MERGED" ]; then
  SETS='release merged'
fi

# scan <release|merged> <folder> <output> [more arguments of docker run]
scan() {
  set=$1
  folder=$2
  output=$3
  shift 3
  if [ "$set" = release ]; then
    docker run --rm --network none "$@" -v "$folder:/app:ro" -v "$WORK:/out" "$IMG" \
      --include-crypto --spec-version 1.7 -o "/out/$output" /app
  else
    docker run --rm --network none "$@" -v "$CDXGEN:/src:ro" -v "$folder:/app:ro" -v "$WORK:/out" \
      -v "$NOTE011/merged-fix:/merged-fix:ro" --entrypoint sh "$IMG" /merged-fix/run.sh "/out/$output"
  fi
}

# rsa <cbom>: the places and the source types of the entry sha256WithRSAEncryption
rsa() {
  jq -r '[.components[] | select(.type == "cryptographic-asset" and .name == "sha256WithRSAEncryption")] |
    if length == 0 then "  no entry sha256WithRSAEncryption" else .[] |
    ((.properties[] | select(.name == "cdx:crypto:sourceLocation") | "  place: \(.value)"),
     (.properties[] | select(.name == "cdx:crypto:sourceType") | "  source type: \(.value)")) end' "$1"
}

rm -rf "${WORK:?}"
mkdir -p "$WORK/one" "$WORK/two" "$WORK/log"
cp "$HERE/cases/negative/n16-refused-by-comparison.js" "$WORK/one/"
cp "$HERE/cases/negative/n16-refused-by-comparison.js" "$HERE/cases/grid/token-sign/control--literal.js" "$WORK/two/"
cp "$HERE/cases/grid/sign/control--literal.js" "$HERE/cases/grid/sign/kept--literal.js" "$WORK/log/"

echo "Run on $(date -u '+%d %b %Y, %H:%M UTC')"
for set in $SETS; do
  echo
  echo "======== with the $set"

  echo
  echo "== 1. negative/n16-refused-by-comparison.js alone"
  scan "$set" "$WORK/one" one.json > /dev/null 2>&1
  rsa "$WORK/one.json"

  echo
  echo "== 2. The same file beside grid/token-sign/control--literal.js, which signs a token with RS256"
  scan "$set" "$WORK/two" two.json > /dev/null 2>&1
  rsa "$WORK/two.json"

  echo
  echo "== 3. In debug mode, grid/sign/control--literal.js (its call is read) and grid/sign/kept--literal.js (it is not)"
  scan "$set" "$WORK/log" log.json -e CDXGEN_DEBUG_MODE=debug > "$WORK/log-$set.txt" 2>&1
  jq -r '"  cryptographic entries: \([.components[] | select(.type == "cryptographic-asset") | "\(.name) at \([.properties[] | select(.name == "cdx:crypto:sourceLocation") | .value] | join(", "))"] | join("; "))"' "$WORK/log.json"
  echo "  lines of the debug output: $(wc -l < "$WORK/log-$set.txt" | tr -d ' ')"
  for word in control--literal.js kept--literal.js createSign; do
    echo "  lines that have \"$word\": $(grep -c -F "$word" "$WORK/log-$set.txt")"
  done
done

rm -rf "${WORK:?}"
