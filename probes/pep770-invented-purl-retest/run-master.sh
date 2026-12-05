#!/bin/sh
# The PEP 770 probe (cdxgen issue 4928) again, on a cdxgen source checkout instead of the 13.9.0 image.
# Same cases and oracle as probes/pep770-invented-purl at 498fdfb (build.py rewrites them byte for byte).
# cdxgen runs from the checkout with the dependencies of its own lockfile (pnpm install --frozen-lockfile
# --prod --ignore-scripts), inside the 13.9.0 image only for its Node.js 26. Every scan runs alone, with the
# network off, the case folder and the checkout mounted read-only.
#
#   sh run-master.sh /path/to/cdxgen-checkout
#
# The checker is check_nested.py: check.py of the probe, except that it also looks at nested components,
# because master puts the components of an embedded SBOM under the distribution that carries it.
set -eu
cd "$(dirname "$0")"
here=$(pwd)
RUNNER=$1
IMAGE=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
SHORT=$(git -C "$RUNNER" rev-parse --short=7 HEAD)
OUT=sboms-$SHORT
rm -rf "$OUT" && mkdir -p "$OUT"

for dir in cases/*/; do
  case_id=$(basename "$dir")
  for where in wheel installed; do
    docker run --rm --network none -v "$RUNNER:/opt/cdxgen-src:ro" -v "$here/cases/$case_id/$where:/app:ro" \
      -v "$here/$OUT:/out" --entrypoint node "$IMAGE" /opt/cdxgen-src/bin/cdxgen.js \
      --spec-version 1.7 --no-progress --color never -o "/out/$case_id-$where.json" /app \
      > "$OUT/$case_id-$where.log" 2>&1
  done
done

docker run --rm --network none -e SEARCH_MAVEN_ORG=false -v "$RUNNER:/opt/cdxgen-src:ro" -v "$here/cases-jar:/app:ro" \
  -v "$here/$OUT:/out" --entrypoint node "$IMAGE" /opt/cdxgen-src/bin/cdxgen.js \
  -t jar --spec-version 1.7 --no-progress --color never -o /out/jar.json /app > "$OUT/jar.log" 2>&1

version=$(docker run --rm --network none -v "$RUNNER:/opt/cdxgen-src:ro" --entrypoint node "$IMAGE" \
  /opt/cdxgen-src/bin/cdxgen.js --version 2>/dev/null | head -1 | sed 's/\x1b\[[0-9;]*m//g')
{
  echo "Run: $(date -u +%Y-%m-%dT%H:%MZ)  cdxgen: $(git -C "$RUNNER" log -1 --format='%h of %cs' HEAD) ($version), its locked dependencies, Node.js of $IMAGE  flags: --spec-version 1.7, network off"
  echo
  python3 -I check_nested.py "$OUT"
  echo
  echo "The jar reader (-t jar), one document under META-INF/sbom/"
  echo
  python3 -I jar_nested.py check "$OUT/jar.json"
} | tee "results-$SHORT.txt"
