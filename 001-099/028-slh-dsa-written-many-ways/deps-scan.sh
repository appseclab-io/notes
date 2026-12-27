#!/bin/sh
# Controls for the Java, Go and Python cases. In the plain scan a missing entry could be
# the fault of our set-up: no dependencies (the network is off), or an analyzer that
# cdxgen only starts with --evidence (golem, for Go). Here each language is scanned
# with its type named, --evidence on, and the Java and Go dependencies at hand.
# The python cases run without liboqs-python installed.
# Positive controls: controls/go-stdlib (ECDSA and ML-DSA of Go's own library) and
# controls/python-stdlib (hashlib and hmac). Negative control: controls/java-unused, where a
# constant holds the name of a set and is only printed.
#   M2_VOLUME=<docker volume with repository/, owned by uid 1000> TOOLS=<see README> sh deps-scan.sh 13.12.0
set -u
V=${1:?release}; : "${M2_VOLUME:?}" "${TOOLS:?}"
IMG=ghcr.io/cdxgen/cdxgen:v$V-arm64
[ "$V" = 13.12.0 ] && IMG=$IMG@sha256:f2a984185d3e30f769c9171bef2e65b7956e47fa8283ed7cd94cfc173418e40d
HERE=$(cd "$(dirname "$0")" && pwd) && cd "$HERE" || exit 2
# cdxgen's build tools write into the project, so each project is a copy.
rm -rf work/deps && mkdir -p work/deps cboms work/scan
cp -R cases/java work/deps/java; cp -R cases/go work/deps/go; cp -R cases/python work/deps/python; cp -R controls/go-stdlib controls/python-stdlib controls/java-unused work/deps/
run() {
  n=$1; type=$2; shift 2
  rm -f "cboms/control-$n-$V.json"
  docker run --rm --network none -v "$HERE/work/deps/$n:/app" -v "$HERE/cboms:/out" "$@" "$IMG" -t "$type" --include-crypto --evidence --spec-version 1.7 -o "/out/control-$n-$V.json" /app > "work/scan/control-$n-$V.log" 2>&1
  echo "control $n exit $?: $(jq -r '[.components[] | select(.type == "cryptographic-asset") | .name] | unique | if length == 0 then "no cryptographic asset" else join(", ") end' "cboms/control-$n-$V.json")"
}
{ run java java -v "$M2_VOLUME:/home/cyclonedx/.m2" -e MVN_ARGS=-o
  run java-unused java; } &
{ run go go -v "$TOOLS/gomod:/gomod:ro" -e GOMODCACHE=/gomod -e GOPROXY=off -e GOFLAGS=-mod=mod -e GOTOOLCHAIN=local
  run go-stdlib go -e GOPROXY=off -e GOTOOLCHAIN=local
  run python python
  run python-stdlib python; } &
wait
rm -f cboms/*.atom cboms/*.slices*.json cboms/*.map
