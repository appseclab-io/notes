#!/bin/sh
# Three checks that run.sh leaves out because they take about eight minutes:
# every file run again ten times with its calls made at once, to see that the
# counts do not change from run to run; the folder scanned with other
# settings; and every file of the grid scanned alone. The scans use the
# cdxgen source at master.
#
# Run it from this folder, after run.sh:
#   sh extra-checks.sh /path/to/cdxgen > results-extra-checks.txt 2>&1
set -u

IMG=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
MASTER=2547b2e7403fa3f5d970b8d6d65c1b18f50b086f
HERE=$(pwd)
CDXGEN=${1:-}
WORK="$HERE/work"

if [ -z "$CDXGEN" ] || ! git -C "$CDXGEN" cat-file -e "$MASTER^{commit}" 2>/dev/null; then
  echo "usage: sh extra-checks.sh /path/to/cdxgen   (a git clone of cdxgen with commit $MASTER)"
  exit 1
fi
if [ ! -f "$HERE/cboms/cbom-2547b2e.json" ]; then
  echo "cboms/cbom-2547b2e.json is not there: run run.sh first"
  exit 1
fi
short=$(printf '%.7s' "$MASTER")
if [ ! -d "$WORK/src-$short" ]; then
  mkdir -p "$WORK/src-$short"
  git -C "$CDXGEN" archive "$MASTER" | tar -x -C "$WORK/src-$short" || exit 1
fi

# scans <alone|settings>: the source set up as in ../011-what-is-a-cbom/merged-fix/run.sh
scans() {
  docker run --rm --network none -v "$WORK/src-$short:/src:ro" -v "$HERE:/lab:ro" \
    -v "$HERE/../015-what-a-cbom-says-about-keys/keys:/keys015:ro" --entrypoint sh "$IMG" -c \
    'mkdir -p /tmp/cdx && for item in bin lib data package.json; do cp -R "/src/$item" /tmp/cdx/ || exit 1; done && ln -s /opt/cdxgen/node_modules /tmp/cdx/node_modules && node /lab/checks/extra-scans.mjs "$0"' "$1"
}

echo "== the calls made at once, repeated"
docker run --rm --network none -v "$HERE:/lab:ro" -w /lab --entrypoint node "$IMG" checks/repeat-at-once.mjs || exit 1
echo
echo "== the folder scanned with other settings (cdxgen source at $short)"
scans settings || exit 1
echo
echo "== each of the 216 files scanned alone (cdxgen source at $short)"
scans alone || exit 1
