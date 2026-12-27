#!/bin/sh
# Runs every Java, Go and Python case once and saves what each printed in
# work/langs/<group>.jsonl, for oracle.mjs. Java runs on this machine (Java 21 or
# later, Bouncy Castle 1.87 from the local Maven repository); Go and Python run in
# the cdxgen image with the network off, with the module cache and liboqs that
# TOOLS holds (see the README: CIRCL v1.6.5, liboqs 0.16.0, liboqs-python 0.16.0.2).
#   TOOLS=/path/to/tools sh run-langs.sh
set -u
HERE=$(pwd)
TOOLS=${TOOLS:?set TOOLS to the folder with gomod/, liboqs/ and pyoqs/}
BC=${BC:-$HOME/.m2/repository/org/bouncycastle/bcprov-jdk18on/1.87/bcprov-jdk18on-1.87.jar}
IMG=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
mkdir -p work/langs
: > work/langs/java.jsonl

# one <group> <file> <command...>: a line of JSON with what the command printed
one() {
  group=$1 file=$2
  shift 2
  out=$("$@" 2> work/langs/err.txt) && err="" || err=$(cat work/langs/err.txt)
  jq -cn --arg file "$file" --arg stdout "$out" --arg error "$err" '{file: $file, stdout: $stdout} + (if $error == "" then {} else {error: $error} end)' >> "work/langs/$group.jsonl"
}

java -version 2>&1 | head -1
for f in cases/java/src/main/java/lab/*.java; do
  one java "${f#cases/}" java -cp "$BC" "$f"
done

# Go: build every program once, then run each. Python: run each file. What each
# printed goes to work/langs/<group>/<name>.out and .err; the lines of JSON are made here.
rm -rf work/langs/go work/langs/python && mkdir -p work/langs/go work/langs/python
docker run --rm --network none -u 0 -v "$HERE/cases/go:/go-cases:ro" -v "$TOOLS:/tools" -v "$HERE/work/langs/go:/out" \
  -e GOMODCACHE=/tools/gomod -e GOCACHE=/tools/gocache -e GOTOOLCHAIN=local -e GOPROXY=off \
  --entrypoint sh "$IMG" -c '
  go version
  cd /go-cases && mkdir -p /tmp/bin && go build -o /tmp/bin/ ./cmd/... || exit 1
  for d in cmd/*/; do n=$(basename $d); /tmp/bin/$n > /out/$n.out 2> /out/$n.err; done'
docker run --rm --network none -u 0 -v "$HERE/cases/python:/py:ro" -v "$TOOLS:/tools:ro" -v "$HERE/work/langs/python:/out" \
  -e OQS_INSTALL_PATH=/tools/liboqs -e LD_LIBRARY_PATH=/tools/liboqs/lib64 -e PYTHONPATH=/tools/pyoqs \
  --entrypoint sh "$IMG" -c '
  for f in /py/*.py; do n=$(basename $f .py); python3 "$f" > /out/$n.out 2> /out/$n.err; done'
lines() {
  group=$1 path=$2
  : > "work/langs/$group.jsonl"
  for out in work/langs/$group/*.out; do
    n=$(basename "$out" .out)
    err=$(grep -v -i 'faulthandler' "work/langs/$group/$n.err")
    jq -cn --arg file "$(printf "$path" "$n")" --rawfile stdout "$out" --arg error "$err" '{file: $file, stdout: $stdout} + (if $error == "" then {} else {error: $error} end)' >> "work/langs/$group.jsonl"
  done
}
lines go 'go/cmd/%s/main.go'
lines python 'python/%s.py'
rm -f work/langs/err.txt
wc -l work/langs/*.jsonl
