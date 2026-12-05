#!/bin/sh
# The same 21 cases (c01-t03 and Pillow) with FETCH_LICENSE=true and the network off. With that setting cdxgen
# looks Python components up on PyPI. Here every lookup fails, so this runs the branch PR 4947 describes as
# "both when the lookup succeeded and when it failed": on 13.9.0 a failed lookup still set a pkg:pypi purl.
# The branch where PyPI answers is not run.
#
#   sh run-fetch-license.sh /path/to/cdxgen-checkout   cdxgen from a checkout, with its locked dependencies
#   sh run-fetch-license.sh image                      the 13.9.0 image itself, as the control
#
# The checker is check_nested.py, the same as for run-master.sh.
set -eu
cd "$(dirname "$0")"
here=$(pwd)
IMAGE=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
if [ "$1" = image ]; then
  LABEL=v13.9.0
  WHAT="the image $IMAGE"
else
  RUNNER=$1
  LABEL=$(git -C "$RUNNER" rev-parse --short=7 HEAD)
  WHAT="$(git -C "$RUNNER" log -1 --format='%h of %cs' HEAD), its locked dependencies, Node.js of $IMAGE"
fi
OUT=sboms-$LABEL-fetch-license
rm -rf "$OUT" && mkdir -p "$OUT"

scan() {
  if [ "$LABEL" = v13.9.0 ]; then
    docker run --rm --network none -e FETCH_LICENSE=true -v "$here/cases/$1/$2:/app:ro" -v "$here/$OUT:/out" \
      "$IMAGE" --spec-version 1.7 --no-progress --color never -o "/out/$1-$2.json" /app
  else
    docker run --rm --network none -e FETCH_LICENSE=true -v "$RUNNER:/opt/cdxgen-src:ro" \
      -v "$here/cases/$1/$2:/app:ro" -v "$here/$OUT:/out" --entrypoint node "$IMAGE" \
      /opt/cdxgen-src/bin/cdxgen.js --spec-version 1.7 --no-progress --color never -o "/out/$1-$2.json" /app
  fi
}

for dir in cases/*/; do
  case_id=$(basename "$dir")
  for where in wheel installed; do
    scan "$case_id" "$where" > "$OUT/$case_id-$where.log" 2>&1
  done
done

{
  echo "Run: $(date -u +%Y-%m-%dT%H:%MZ)  cdxgen: $WHAT  flags: --spec-version 1.7, FETCH_LICENSE=true, network off"
  echo
  python3 -I check_nested.py "$OUT"
} | tee "results-$LABEL-fetch-license.txt"
