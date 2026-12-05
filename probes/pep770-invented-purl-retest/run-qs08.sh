#!/bin/sh
# A real venv: the one of the QS08 probe (probes/qs08-quantum-sbom/project at the notes tag
# linked/qs08-owasp-issue-69, with its .venv of about 560 MB that is never committed). Three of its distributions
# ship a PEP 770 SBOM (Pillow 13.0.0, pyqir 0.12.9, rustworkx 0.18.1): 173 components, 157 with a stated purl.
# The oracle, qs08-oracle.json, is written by qs08_oracle.py from those documents alone, before any scan.
#
#   sh run-qs08.sh /path/to/qs08/project /path/to/cdxgen-checkout
#
# Same two scans as the QS08 probe (defaults; research profile with --deep and --evidence), network off,
# the project mounted read-only, cdxgen from the checkout with its locked dependencies.
set -eu
cd "$(dirname "$0")"
here=$(pwd)
PROJECT=$1
RUNNER=$2
IMAGE=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
SHORT=$(git -C "$RUNNER" rev-parse --short=7 HEAD)
OUT=qs08-$SHORT
rm -rf "$OUT" && mkdir -p "$OUT"

python3 -I qs08_oracle.py "$PROJECT/.venv" > "$OUT/oracle-check.json"
cmp -s "$OUT/oracle-check.json" qs08-oracle.json || { echo "the venv is not the one of qs08-oracle.json"; exit 1; }
rm "$OUT/oracle-check.json"

docker run --rm --network none -v "$RUNNER:/opt/cdxgen-src:ro" -v "$PROJECT:/app:ro" -v "$here/$OUT:/out" \
  --entrypoint node "$IMAGE" /opt/cdxgen-src/bin/cdxgen.js \
  --spec-version 1.7 --no-progress --color never -o /out/cdxgen-default.json /app > "$OUT/cdxgen-default.log" 2>&1
docker run --rm --network none -v "$RUNNER:/opt/cdxgen-src:ro" -v "$PROJECT:/app:ro" -v "$here/$OUT:/out" \
  --entrypoint node "$IMAGE" /opt/cdxgen-src/bin/cdxgen.js \
  --spec-version 1.7 --no-progress --color never --profile research --deep --evidence \
  -o /out/cdxgen-research-deep.json /app > "$OUT/cdxgen-research-deep.log" 2>&1

{
  echo "Run: $(date -u +%Y-%m-%dT%H:%MZ)  cdxgen: $(git -C "$RUNNER" log -1 --format='%h of %cs' HEAD), its locked dependencies, Node.js of $IMAGE  network off"
  echo
  python3 -I qs08_check.py qs08-oracle.json "$OUT/cdxgen-default.json" "$OUT/cdxgen-research-deep.json"
} | tee "results-qs08-$SHORT.txt"
