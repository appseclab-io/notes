#!/bin/sh
# Builds the cases, scans each one alone with cdxgen (network off, case folder read-only) and writes results.txt.
#
#   sh run.sh
#
# Needs Python 3 and Docker with the image below. Nothing is downloaded and nothing is installed.
set -eu
cd "$(dirname "$0")"
here=$(pwd)

# On Intel or AMD, use the tag v13.9.0-amd64.
CDXGEN=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64

python3 -I build.py
rm -rf sboms && mkdir -p sboms

for dir in cases/*/; do
  case_id=$(basename "$dir")
  for where in wheel installed; do
    docker run --rm --network none -v "$here/cases/$case_id/$where:/app:ro" -v "$here/sboms:/out" "$CDXGEN" \
      --spec-version 1.7 --no-progress --color never -o "/out/$case_id-$where.json" /app \
      > "sboms/$case_id-$where.log" 2>&1
  done
done

# The other embedded-SBOM reader: a jar with a document under META-INF/sbom/ (Quarkus). SEARCH_MAVEN_ORG=false keeps
# cdxgen from trying to identify the jar by its hash on Maven Central, which the network being off would refuse anyway.
python3 -I jar.py build
docker run --rm --network none -e SEARCH_MAVEN_ORG=false -v "$here/cases-jar:/app:ro" -v "$here/sboms:/out" "$CDXGEN" \
  -t jar --spec-version 1.7 --no-progress --color never -o /out/jar.json /app > sboms/jar.log 2>&1

{
  echo "Run: $(date -u +%Y-%m-%dT%H:%MZ)  image: $CDXGEN  flags: --spec-version 1.7, network off"
  echo
  python3 -I check.py
  echo
  echo "The jar reader (-t jar), one document under META-INF/sbom/"
  echo
  python3 -I jar.py check
} | tee results.txt
