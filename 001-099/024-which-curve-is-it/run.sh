#!/bin/sh
# Runs every case once and checks the curve it made (the oracle), proves the oracle with
# swapped curves, then scans cases/ and files/ with cdxgen 13.9.0 (the image), cdxgen at the
# commit named below as SOURCE (its master of 4 Dec 2026, in no release), and files/ with
# CBOMkit-theia (it reads keys and certificates, not code). Every container runs with the
# network off and the scanned folder mounted read-only. It writes cboms/ and verdicts.csv.
#
# Run it from this folder (it runs generate.mjs and make-files.sh first: the keys are new on every run):
#   sh run.sh /path/to/cdxgen > results.txt 2>&1
# The path is a checkout of https://github.com/cdxgen/cdxgen at SOURCE with the dependencies
# of its own lockfile installed (pnpm install --frozen-lockfile --prod --ignore-scripts),
# run with the Node.js of the 13.9.0 image.
set -u
IMG=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
THEIA=ghcr.io/cbomkit/cbomkit-theia@sha256:a8ff14d704bee22b3b870555c9178ca82d2318320e5ed759ebfd8e30b6fa6981
SOURCE=cdb9f7ae7
HERE=$(pwd)
CDXGEN=${1:-}
if [ -z "$CDXGEN" ] || [ "$(git -C "$CDXGEN" rev-parse --short=9 HEAD 2>/dev/null)" != "$SOURCE" ]; then
  echo "usage: sh run.sh /path/to/cdxgen   (a checkout of cdxgen at commit $SOURCE)"
  exit 1
fi
step() { echo; echo "== $1"; }
node_here() { docker run --rm --network none -v "$HERE:/lab:ro" -w /lab --entrypoint node "$IMG" --disable-warning=ExperimentalWarning "$@"; }
release() { docker run --rm --network none -v "$1:/app:ro" -v "$HERE/cboms:/out" "$IMG" --include-crypto --spec-version 1.7 -o "/out/$2" /app > "$HERE/work/$2.log" 2>&1; }
master() { docker run --rm --network none -v "$CDXGEN:/opt/cdxgen-src:ro" -v "$1:/app:ro" -v "$HERE/cboms:/out" --entrypoint node "$IMG" /opt/cdxgen-src/bin/cdxgen.js --include-crypto --spec-version 1.7 --no-progress --color never -o "/out/$2" /app > "$HERE/work/$2.log" 2>&1; }
rm -rf cboms work && mkdir -p cboms work
node generate.mjs > /dev/null && sh make-files.sh > /dev/null 2>&1 || { echo "generate.mjs or make-files.sh failed"; exit 1; }

step "Versions"
date -u '+Run on %d %b %Y, %H:%M UTC'
docker image inspect "$IMG" --format 'image {{index .RepoDigests 0}}'
docker run --rm --network none --entrypoint sh "$IMG" -c 'echo "cdxgen $(node -p "require(\"/opt/cdxgen/package.json\").version"), Node.js $(node --version), OpenSSL $(node -p process.versions.openssl)"'
git -C "$CDXGEN" log -1 --date=format:'%d %b %Y' --format='cdxgen source: commit %h of %cd, %s'
docker image inspect "$THEIA" --format 'CBOMkit-theia {{index .RepoDigests 0}}, revision {{index .Config.Labels "org.opencontainers.image.revision"}}, created {{index .Config.Labels "org.opencontainers.image.created"}}'
jq -r '"cases/: \(.cases | length) code files: " + ([.cases[].group] | group_by(.) | map("\(.[0]) \(length)") | join(", "))' manifest.json
echo "files/: $(ls files | wc -l | tr -d ' ') files (key, public key and JWK for 8 curves, a certificate for the 6 that sign)"

step "1. Every case, run once; the curve read from the key it made"
node_here oracle.mjs || echo "THE ORACLE FAILED: the verdicts below mean nothing"

step "2. The oracle with every expected curve swapped: it must catch them all"
node_here oracle.mjs --mutate | tail -1

step "3. Scans"
release "$HERE/cases" cases-13.9.0.json
master "$HERE/cases" cases-$SOURCE.json
release "$HERE/files" files-13.9.0.json
master "$HERE/files" files-$SOURCE.json
docker run --rm --network none -v "$HERE/files:/scan:ro" "$THEIA" dir /scan > cboms/files-theia.json 2> work/files-theia.log
rm -f cboms/*.atom cboms/*.slices.json
for f in cboms/*.json; do
  printf '%s: %s cryptographic entries\n' "$(basename "$f")" "$(jq '[.components[]? | select(.type == "cryptographic-asset")] | length' "$f")"
done

step "4. Code: what each CBOM says of the curve each case ran"
node score.mjs cboms/cases-13.9.0.json "cboms/cases-$SOURCE.json"

step "5. Files: what each CBOM says of the curve of each key, public key, certificate and JWK"
node score-files.mjs cboms/files-13.9.0.json "cboms/files-$SOURCE.json" cboms/files-theia.json
