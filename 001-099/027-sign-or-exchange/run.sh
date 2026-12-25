#!/bin/sh
# Runs the whole lab: makes the cases and files, runs every case once (the oracle reads the
# curve and the role from what the run made), proves the oracle with swapped roles, scans with
# cdxgen 13.9.0 and 13.12.0 (images), cdxgen at SOURCE (master of 4 Dec 2026, in no release then),
# CBOMkit-theia and CBOMkit 3.0.0-beta.3, checks that a merged entry takes its name from its
# neighbours, and scores.
# Every container runs with the network off and the scanned folder mounted read-only.
#
#   sh run.sh /path/to/cdxgen /path/to/cbomkit-linux-arm64.tar.gz > results.txt 2>&1
# The path is a checkout of https://github.com/cdxgen/cdxgen at SOURCE with the dependencies of
# its own lockfile installed (pnpm install --frozen-lockfile --prod --ignore-scripts).
set -u
IMG=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
THEIA=ghcr.io/cbomkit/cbomkit-theia@sha256:a8ff14d704bee22b3b870555c9178ca82d2318320e5ed759ebfd8e30b6fa6981
SOURCE=cdb9f7ae7
HERE=$(pwd)
CDXGEN=${1:-}
TARBALL=${2:-}
NEW=ghcr.io/cdxgen/cdxgen:v13.12.0-arm64
CK3_SHA256=8a26da70d584123c30b195f038575310cc3e9f02ef7c917f21ac367519ef105e
if [ -z "$CDXGEN" ] || [ "$(git -C "$CDXGEN" rev-parse --short=9 HEAD 2>/dev/null)" != "$SOURCE" ]; then
  echo "usage: sh run.sh /path/to/cdxgen /path/to/cbomkit-linux-arm64.tar.gz   (a checkout of cdxgen at commit $SOURCE; the CBOMkit 3.0.0-beta.3 release bundle, SHA-256 $CK3_SHA256)"; exit 1
fi
[ "$(shasum -a 256 "$TARBALL" 2>/dev/null | cut -d" " -f1)" = "$CK3_SHA256" ] || { echo "$TARBALL is not the CBOMkit 3.0.0-beta.3 bundle (SHA-256 $CK3_SHA256)"; exit 1; }
step() { echo; echo "== $1"; }
node_here() { docker run --rm --network none -v "$HERE:/lab:ro" -w /lab --entrypoint node "$IMG" "$@"; }
rm -rf work && mkdir -p work/ck3 && tar -xzf "$TARBALL" -C work/ck3 || { echo "could not extract $TARBALL"; exit 1; }
CBOMKIT=$HERE/work/ck3/cbomkit
node generate.mjs > /dev/null && sh make-files.sh > /dev/null 2>&1 || { echo "generate.mjs or make-files.sh failed"; exit 1; }

step "Versions"
date -u '+Run on %d %b %Y, %H:%M UTC'
docker image inspect "$IMG" --format 'image {{index .RepoDigests 0}}'
docker run --rm --network none --entrypoint sh "$IMG" -c 'echo "cdxgen $(node -p "require(\"/opt/cdxgen/package.json\").version"), Node.js $(node --version), OpenSSL $(node -p process.versions.openssl)"'
git -C "$CDXGEN" log -1 --date=format:'%d %b %Y' --format='cdxgen source: commit %h of %cd, %s'
docker image inspect "$NEW" --format 'image {{index .RepoDigests 0}}'
docker run --rm --network none --entrypoint sh "$NEW" -c 'echo "cdxgen $(node -p "require(\"/opt/cdxgen/package.json\").version")"'
echo "CBOMkit 3.0.0-beta.3: cbomkit-linux-arm64.tar.gz, SHA-256 $CK3_SHA256 (checked by this script)"
docker image inspect "$THEIA" --format 'CBOMkit-theia {{index .RepoDigests 0}}, revision {{index .Config.Labels "org.opencontainers.image.revision"}}'
openssl version
jq -r '"cases/: \(.cases | length) code files: " + ([.cases[].group] | group_by(.) | map("\(.[0]) \(length)") | join(", "))' manifest.json
echo "files/: $(jq '.files | length' manifest.json) keys, certificates, SSH keys and JWKs, and an sshd_config"

step "1. Every case, run once: curve and role read from what it made"
node_here oracle.mjs || echo "THE ORACLE FAILED: the verdicts below mean nothing"

step "2. The oracle with one role of every case swapped: it must catch them all"
node_here oracle.mjs --mutate | tail -1

step "3. Scans (the whole of cases/, files/, and every case alone)"
sh scan.sh "$CDXGEN" "$CBOMKIT"
for f in cboms/*.json; do printf '%s: %s cryptographic entries\n' "$(basename "$f")" "$(jq '[.components[]? | select(.type == "cryptographic-asset")] | length' "$f")"; done
echo "cboms/one/: $(ls cboms/one | wc -l | tr -d ' ') CBOMs, one per case and scanner"

step "4. One entry for two files: a file that signs beside a file that runs ECDH (cdxgen $SOURCE)"
S=work/order; mkdir -p $S/out
pair() { mkdir -p "$S/$1/a1" "$S/$1/a2"; cp "cases/$2/case.js" "$S/$1/a1/"; [ -n "${3:-}" ] && cp "cases/$3/case.js" "$S/$1/a2/"; true; }
scan_pair() {
  docker run --rm --network none -v "$CDXGEN:/opt/cdxgen-src:ro" -v "$HERE/$S/$1:/app:ro" -v "$HERE/$S/out:/out" --entrypoint node "$IMG" /opt/cdxgen-src/bin/cdxgen.js --include-crypto --spec-version 1.7 --no-progress --color never -o "/out/$1.json" /app > /dev/null 2>&1
  echo "  $2: $(jq -r --arg c "$3" '[.components[] | select(.cryptoProperties.assetType == "algorithm") | select(.name | test($c)) | "\(.name), primitive \(.cryptoProperties.algorithmProperties.primitive), \(.cryptoProperties.algorithmProperties.cryptoFunctions | join("+")), at \([.evidence.occurrences[].location] | unique | join(" "))"] | join("; ")' "$S/out/$1.json")"
}
pair P1 c01; pair P2 c25; pair P3 c01 c25; pair P4 c25 c01; pair K1 c02; pair K2 c26; pair K3 c02 c26; pair K4 c26 c02
scan_pair P1 "a1 signs (P-256)            " P256
scan_pair P2 "a1 runs ECDH (P-256)        " P256
scan_pair P3 "a1 signs, a2 runs ECDH      " P256
scan_pair P4 "a1 runs ECDH, a2 signs      " P256
scan_pair K1 "a1 signs (secp256k1)        " secp256k1
scan_pair K2 "a1 runs ECDH (secp256k1)    " secp256k1
scan_pair K3 "a1 signs, a2 runs ECDH      " secp256k1
scan_pair K4 "a1 runs ECDH, a2 signs      " secp256k1

step "5. Verdicts"
node score.mjs
