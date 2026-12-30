#!/bin/sh
# Every step of the lab, in order. Writes results.txt's content to stdout:
#   sh run.sh > results.txt 2>&1
# Needs Docker and the images named in scan.sh; builds appseclab/fw-tools from Dockerfile.tools.
set -u
HERE=$(cd "$(dirname "$0")" && pwd); cd "$HERE"
echo "run of $(date -u +%Y-%m-%dT%H:%MZ)"
echo; echo "== The tools"
docker image inspect appseclab/fw-tools:1 >/dev/null 2>&1 || docker build -q -t appseclab/fw-tools:1 -f Dockerfile.tools . >/dev/null
docker run --rm --network none appseclab/fw-tools:1 sh -c 'cat /etc/alpine-release; openssl version; mksquashfs -version | head -1; cpio --version | head -1; gcc --version | head -1'
for i in $(grep -E '^(CDXGEN|CDXGEN_OLD|THEIA|THEIA_OLD|TRUFFLEHOG|GITLEAKS)=' scan.sh | cut -d= -f2); do echo "$i $(docker image inspect --format '{{.Id}}' "$i")"; done
for i in $(grep -E '^CDXGEN(_OLD)?=' scan.sh | cut -d= -f2); do
  docker run --rm --network none "$i" --version 2>&1 | head -1 | LC_ALL=C sed "s/$(printf '\033')\[[0-9;]*m//g"
  echo "Its lines the README quotes:"
  docker run --rm --network none --entrypoint sh "$i" -c 'cd /opt/cdxgen && grep -n "etc/ssl/private/\|\"etc/nginx\"" lib/inventory/rootfsCerts.js; grep -n "matched by header line only" lib/inventory/certificates.js'
done
docker run --rm --network none "$(grep '^TRUFFLEHOG=' scan.sh | cut -d= -f2)" --version 2>&1 | tail -1
docker run --rm --network none "$(grep '^GITLEAKS=' scan.sh | cut -d= -f2)" version
echo "opencbom $(git -C "${OPENCBOM:-../../../tools/opencbom}" rev-parse HEAD) (tag appseclab-2026-12-13), node $(node --version)"
echo; echo "== Generate, then check the oracle"
rm -rf work && mkdir -p work
docker run --rm --network none -v "$HERE:/lab" -w /lab appseclab/fw-tools:1 sh -c 'python3 generate.py /lab/work && python3 oracle.py /lab/work && python3 mutants.py /lab/work' || { echo "the oracle failed: stop"; exit 1; }
jq -r '.images | to_entries[] | "\(.key) \(.value.size) \(.value.sha256)"' work/manifest.json
echo "PEM private-key labels readable as bytes in each image (grep -c of the label, no unpacking):"
for f in work/images/*; do echo "$(basename "$f") $(LC_ALL=C grep -ao -- '-----BEGIN [A-Z ]*PRIVATE KEY-----' "$f" | wc -l | tr -d ' ')"; done
echo; echo "== Scan"
sh scan.sh | sort
echo; echo "== Read"
python3 -I score.py
