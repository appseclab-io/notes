#!/bin/sh
# Builds the probe, writes the oracle, runs the SBOM generators with the network off and writes results.txt.
#
#   sh run.sh
#
# Needs Python 3.12 and Docker. The network is used once, to install the four SDKs into project/.venv (about 560 MB,
# wheels only, never committed). Every scan runs in Docker with --network none and reads project/ read-only.
#
#   PYTHON=/path/to/python3.12 sh run.sh     another interpreter for the venv
#   WITH_SYFT_TRIVY=1 sh run.sh              also run Syft and Trivy (pulls their images if they are not here)
set -eu
cd "$(dirname "$0")"
here=$(pwd)
PYTHON="${PYTHON:-python3.12}"

# On Intel or AMD, use the tag v13.9.0-amd64.
CDXGEN=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
SYFT=anchore/syft:v1.57.2
TRIVY=aquasec/trivy:0.76.2

echo "== The venv: four SDKs pinned in project/requirements.txt, the rest held by pins.txt"
if [ ! -x project/.venv/bin/python ]; then
  "$PYTHON" -m venv project/.venv
  project/.venv/bin/python -m pip install -q --only-binary=:all: -r project/requirements.txt -c pins.txt
fi

echo "== The artifacts, written by the SDKs"
(cd project && .venv/bin/python src/qapp/build_artifacts.py)

echo "== The oracle, before any scan"
"$PYTHON" -I oracle.py

echo "== What a scanner's container sees under artifacts/"
docker run --rm --network none -v "$here/project:/app:ro" --entrypoint find "$CDXGEN" /app/artifacts -type f

mkdir -p sboms

echo "== 1. cdxgen, defaults"
docker run --rm --network none -v "$here/project:/app:ro" -v "$here/sboms:/out" "$CDXGEN" \
  --spec-version 1.7 --no-progress --color never -o /out/cdxgen-default.json /app >/dev/null 2>&1

echo "== 2. cdxgen, research profile with --deep and --evidence"
docker run --rm --network none -v "$here/project:/app:ro" -v "$here/sboms:/out" "$CDXGEN" \
  --spec-version 1.7 --no-progress --color never --profile research --deep --evidence \
  -o /out/cdxgen-research-deep.json /app >/dev/null 2>&1

if [ "${WITH_SYFT_TRIVY:-0}" = 1 ]; then
  echo "== 3. Syft, on the folder"
  docker run --rm --network none -e SYFT_CHECK_FOR_APP_UPDATE=false -v "$here/project:/src:ro" "$SYFT" \
    scan dir:/src -o cyclonedx-json > sboms/syft-dir.json

  echo "== 3b. Syft, told to catalog every file with its SHA-256 (not a default; about 5.6 MB, kept gzipped)"
  docker run --rm --network none -e SYFT_CHECK_FOR_APP_UPDATE=false \
    -e SYFT_FILE_METADATA_SELECTION=all -e SYFT_FILE_METADATA_DIGESTS=sha256 -v "$here/project:/src:ro" "$SYFT" \
    scan dir:/src -o cyclonedx-json | gzip -n -9 > sboms/syft-dir-all-files.json.gz

  # SBOM only: no scanner, no database, no version check, no telemetry. Nothing is downloaded beyond the image.
  TRIVY_SBOM_ONLY='--format cyclonedx --scanners "" --skip-db-update --skip-java-db-update --skip-check-update
    --skip-vex-repo-update --offline-scan --skip-version-check --disable-telemetry --quiet'
  echo "== 4. Trivy, on the folder (fs) and as a root filesystem (rootfs), SBOM only"
  eval docker run --rm --network none -v '"$here/project:/src:ro"' '"$TRIVY"' \
    fs $TRIVY_SBOM_ONLY /src > sboms/trivy-fs.json
  eval docker run --rm --network none -v '"$here/project:/src:ro"' '"$TRIVY"' \
    rootfs $TRIVY_SBOM_ONLY /src > sboms/trivy-rootfs.json
fi

echo "== The positive control: a hand-made SBOM that records what the generators could"
python3 -I control.py

echo "== What each SBOM records of the oracle"
{
  echo "Run: $(date -u +%Y-%m-%dT%H:%MZ)  images: $CDXGEN$( [ "${WITH_SYFT_TRIVY:-0}" = 1 ] && echo ", $SYFT, $TRIVY" )"
  echo
  python3 -I check.py --detail sboms/control-positive.json sboms/cdxgen-*.json $( [ "${WITH_SYFT_TRIVY:-0}" = 1 ] && echo sboms/syft-dir.json sboms/syft-dir-all-files.json.gz sboms/trivy-*.json )
} | tee results.txt
