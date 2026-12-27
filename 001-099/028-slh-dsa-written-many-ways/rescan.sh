#!/bin/sh
# Scans the same folders as scan.sh with later releases of cdxgen and CBOMkit-theia
# (their images), next to the first results: it never touches a CBOM of scan.sh. Network
# off, input read-only, two cdxgen scans at a time. An old CBOM of the same name goes first,
# so a scan that fails cannot leave one behind to be counted.
#   sh rescan.sh            (13.12.0)
#   sh rescan.sh 13.13.0    (another release)
set -u
V=${1:-13.12.0}
IMG=ghcr.io/cdxgen/cdxgen:v$V-arm64
[ "$V" = 13.12.0 ] && IMG=$IMG@sha256:f2a984185d3e30f769c9171bef2e65b7956e47fa8283ed7cd94cfc173418e40d
THEIA=ghcr.io/cbomkit/cbomkit-theia@sha256:97ccaa5c0dea08a324b873b9a1bbbe3e639e3fa47e8c163e9292b70faed54314 # 1.3.0
HERE=$(cd "$(dirname "$0")" && pwd) && cd "$HERE" || exit 2
mkdir -p cboms work/scan
rm -rf work/node-only && mkdir -p work/node-only
(cd cases && tar cf - --exclude ./java --exclude ./go --exclude ./python .) | (cd work/node-only && tar xf -)
release() {
  rm -f "$HERE/cboms/$2"
  docker run --rm --network none -v "$1:/app:ro" -v "$HERE/cboms:/out" "$IMG" --include-crypto --spec-version 1.7 -o "/out/$2" /app > "$HERE/work/scan/$2.log" 2>&1
  echo "$2 exit $? $(jq '.components | length' "$HERE/cboms/$2" 2>/dev/null) components"
}
{ release "$HERE/cases" "cases-$V.json"; release "$HERE/files" "files-$V.json"; } &
{ release "$HERE/work/node-only" "cases-node-$V.json"; release "$HERE/cases/java" "java-$V.json"; } &
wait
for d in cases files; do
  rm -f "cboms/$d-theia-1.3.0.json"
  docker run --rm --network none -v "$HERE/$d:/scan:ro" "$THEIA" dir /scan > "cboms/$d-theia-1.3.0.json" 2> "work/scan/$d-theia-1.3.0.log"
  echo "$d-theia-1.3.0.json exit $? $(jq '.components | length' "cboms/$d-theia-1.3.0.json") components"
done
rm -f cboms/*.atom cboms/*.slices*.json cboms/*.map
