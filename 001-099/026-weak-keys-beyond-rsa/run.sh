#!/bin/sh
# Lab 026: weak and malformed keys beyond RSA. Builds the 44 public keys, has eight
# libraries load and use each one, runs badkeys, and scans the keys with cdxgen 13.9.0,
# the cdxgen master of 4 Dec 2026 (commit SOURCE) and CBOMkit-theia. Prints results.txt.
#
#   BADKEYS=/path/to/venv/bin/badkeys sh run.sh /path/to/cdxgen > results.txt 2>&1
#
# The path is a checkout of https://github.com/cdxgen/cdxgen at SOURCE with its
# dependencies installed (npm ci); without it the master is left out. Without BADKEYS,
# badkeys is left out. Every container runs with the network off.
# The private scalars of the run come from LAB029_SEED, drawn here and never written.
HERE=$(cd "$(dirname "$0")" && pwd)
cd "$HERE" || exit 1
CDXGEN=${1:-}
SOURCE=cdb9f7ae7
IMG=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
THEIA=ghcr.io/cbomkit/cbomkit-theia@sha256:a8ff14d704bee22b3b870555c9178ca82d2318320e5ed759ebfd8e30b6fa6981
BC=${BC:-$HOME/.m2/repository/org/bouncycastle/bcprov-jdk18on/1.87/bcprov-jdk18on-1.87.jar}
mkdir -p work cboms
LAB029_SEED=$(/opt/homebrew/bin/openssl rand -hex 32)
export LAB029_SEED
keys() { python3 -I run-keys.py; }

echo "== Versions"
/opt/homebrew/bin/openssl version
/usr/bin/openssl version
python3 -c 'import cryptography, sys; from cryptography.hazmat.backends.openssl.backend import backend as b; print(f"pyca/cryptography {cryptography.__version__} ({b.openssl_version_text()}), Python {sys.version.split()[0]}")'
node -p '`Node.js ${process.version} (OpenSSL ${process.versions.openssl})`'
docker run --rm --network none --entrypoint node "$IMG" -p '`Node.js ${process.version} (OpenSSL ${process.versions.openssl}), in the cdxgen 13.9.0 image`'
java -version 2>&1 | head -1
echo "BouncyCastle $(basename "$BC")"
go version
docker image inspect "$THEIA" --format 'CBOMkit-theia {{index .RepoDigests 0}}, revision {{index .Config.Labels "org.opencontainers.image.revision"}}'
echo

echo "== The oracle"
python3 -I oracle.py || exit 1
python3 -I make-cases.py && python3 -I make-files.py || exit 1
echo

{
  keys | python3 -I readers.py
  keys | node readers-node.mjs cases
  keys | docker run --rm -i --network none -v "$HERE:/lab:ro" -w /lab --entrypoint node "$IMG" readers-node.mjs cases
  keys | java -cp "$BC" Readers.java cases
  keys | (cd reader-go && go run . ../cases)
} > work/readers.jsonl 2> work/readers.err

rm -f work/badkeys.jsonl
[ -n "${BADKEYS:-}" ] && { echo "badkeys $("$(dirname "$BADKEYS")/python" -c 'import importlib.metadata as m; print(m.version("badkeys"))')"; python3 -I badkeys-run.py "$BADKEYS"; }

docker run --rm --network none -v "$HERE/files:/app:ro" -v "$HERE/cboms:/out" "$IMG" \
  --include-crypto --spec-version 1.7 -o /out/cbom-release.json /app > work/release.log 2>&1
rm -f cboms/cbom-master.json
if [ -n "$CDXGEN" ] && [ "$(git -C "$CDXGEN" rev-parse --short=9 HEAD 2>/dev/null)" = "$SOURCE" ]; then
  docker run --rm --network none -v "$CDXGEN:/opt/cdxgen-src:ro" -v "$HERE/files:/app:ro" -v "$HERE/cboms:/out" --entrypoint node "$IMG" \
    /opt/cdxgen-src/bin/cdxgen.js --include-crypto --spec-version 1.7 --no-progress --color never -o /out/cbom-master.json /app > work/master.log 2>&1
  echo "cdxgen master: commit $SOURCE"
else
  echo "No checkout of cdxgen at $SOURCE: the master is left out."
fi
docker run --rm --network none -v "$HERE/files:/scan:ro" "$THEIA" dir /scan > cboms/cbom-theia.json 2> work/theia.log
echo

keys | python3 -I read-results.py
