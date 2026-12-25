#!/bin/sh
# The cases of note 021, scanned again by three releases of cdxgen: 13.9.0 (the one of the note), 13.11.0 and 13.12.0.
# It needs Docker and the three images. Every container runs with the network off, and the lab is mounted read-only.
# Run it from this folder. On Intel or AMD: ARCH=amd64 sh retest.sh, which we did not run.
#
#   sh retest.sh > results.txt 2>&1
set -u

VERSIONS="13.9.0 13.11.0 13.12.0"
NEW=13.12.0
ARCH=${ARCH:-arm64}
HERE=$(cd "$(dirname "$0")" && pwd)
LAB=$(dirname "$HERE")
WORK="$HERE/work"
QUIET="--disable-warning=MODULE_TYPELESS_PACKAGE_JSON --disable-warning=ExperimentalWarning"

image() { echo "ghcr.io/cdxgen/cdxgen:v$1-$ARCH"; }
fail() { echo "STOPPED: $1"; exit 1; }

for version in $VERSIONS; do
  docker image inspect "$(image "$version")" > /dev/null 2>&1 || fail "no image of $version. Get it with: docker pull $(image "$version")"
done

rm -rf "$WORK" "$HERE/cboms"
mkdir -p "$WORK/out" "$WORK/together" "$WORK/mutants" "$HERE/cboms"
cp -R "$LAB/cases/." "$WORK/together/" || fail "the copy of cases/"
cp -R "$LAB/files" "$WORK/together/files" || fail "the copy of files/"

echo "== Versions"
date -u '+Run on %d %b %Y, %H:%M UTC'
for version in $VERSIONS; do
  docker image inspect "$(image "$version")" --format '{{index .RepoDigests 0}}' || fail "no image of $version"
  docker run --rm --network none --entrypoint sh "$(image "$version")" -c 'echo "  cdxgen $(node -p "require(\"/opt/cdxgen/package.json\").version"), Node.js $(node --version), OpenSSL $(node -p process.versions.openssl)"'
done

echo
echo "== 1. Every case run and checked, on the Node.js of the $NEW image"
# shellcheck disable=SC2086
docker run --rm --network none -v "$LAB:/lab:ro" -w /lab --entrypoint node "$(image $NEW)" $QUIET oracle.mjs || fail "a case did not do what it says"

echo
echo "== 2. The check itself, given thirteen cases changed on purpose"
# shellcheck disable=SC2086
docker run --rm --network none -v "$LAB:/lab:ro" -v "$WORK:/work" -w /lab --entrypoint node "$(image $NEW)" $QUIET mutants.mjs /work/mutants/copy || fail "a changed case passed"

echo
echo "== 3. The scans: cdxgen --include-crypto --spec-version 1.7 -o <output> <folder>"
for version in $VERSIONS; do
  for scan in code together; do
    [ "$scan" = code ] && folder="$LAB/cases" || folder="$WORK/together"
    docker run --rm --network none -v "$folder:/app:ro" -v "$WORK/out:/out" "$(image "$version")" \
      --include-crypto --spec-version 1.7 -o "/out/$scan-$version.json" /app > "$WORK/$scan-$version.log" 2>&1 || fail "cdxgen $version on $scan: exit code not zero"
    [ -s "$WORK/out/$scan-$version.json" ] || fail "cdxgen $version wrote no CBOM of $scan"
    cp "$WORK/out/$scan-$version.json" "$HERE/cboms/"
    echo "cboms/$scan-$version.json  $(grep -o 'Validating BOM.*' "$WORK/$scan-$version.log")"
  done
done

echo
echo "== 4. The CBOMs against the cases"
echo "\$ node tables.mjs cboms verdicts.csv $VERSIONS"
# shellcheck disable=SC2086
docker run --rm --network none -v "$LAB:/lab:ro" -v "$WORK:/work" -w "/lab/$(basename "$HERE")" --entrypoint node "$(image $NEW)" $QUIET tables.mjs cboms /work/verdicts.csv $VERSIONS || fail "the tables"
cp "$WORK/verdicts.csv" "$HERE/verdicts.csv"

rm -rf "$WORK"
