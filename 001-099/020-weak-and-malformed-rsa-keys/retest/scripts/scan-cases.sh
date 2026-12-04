#!/bin/sh
# scan-cases.sh <cases folder> <out folder> <cdxgen checkout> <plugin bin folder> <set...>
set -u
CASES=$1; OUT=$2; CDXGEN=$3; BIN=$4; shift 4
IMG=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
NOTE011="$(cd "$(dirname "$0")/../lab/001-099/011-what-is-a-cbom" && pwd)"
mkdir -p "$OUT"
for s in "$@"; do
  for dir in "$CASES"/*/; do
    c=$(basename "$dir"); o="cbom-$s-$c.json"; log="$OUT/log-$s-$c.txt"
    case "$s" in
      release) docker run --rm --network none -e CDXGEN_DEBUG_MODE=debug -v "${dir%/}:/app:ro" -v "$OUT:/out" "$IMG" --include-crypto --spec-version 1.7 -o "/out/$o" /app > "$log" 2>&1 ;;
      fixed) docker run --rm --network none -e CDXGEN_DEBUG_MODE=debug -e TRUSTINSPECTOR_CMD=/newplugin/trustinspector-cdxgen-linux-arm64 -v "$BIN:/newplugin:ro" -v "$CDXGEN:/src:ro" -v "${dir%/}:/app:ro" -v "$OUT:/out" -v "$NOTE011/merged-fix:/merged-fix:ro" --entrypoint sh "$IMG" /merged-fix/run.sh "/out/$o" > "$log" 2>&1 ;;
      fixedold) docker run --rm --network none -e CDXGEN_DEBUG_MODE=debug -v "$CDXGEN:/src:ro" -v "${dir%/}:/app:ro" -v "$OUT:/out" -v "$NOTE011/merged-fix:/merged-fix:ro" --entrypoint sh "$IMG" /merged-fix/run.sh "/out/$o" > "$log" 2>&1 ;;
      fixednoplugin) docker run --rm --network none -e CDXGEN_DEBUG_MODE=debug -e TRUSTINSPECTOR_CMD=/nonexistent/trustinspector -v "$CDXGEN:/src:ro" -v "${dir%/}:/app:ro" -v "$OUT:/out" -v "$NOTE011/merged-fix:/merged-fix:ro" --entrypoint sh "$IMG" /merged-fix/run.sh "/out/$o" > "$log" 2>&1 ;;
    esac
    rm -f "$OUT/js-app.atom"; find "$OUT" -maxdepth 1 -name '*.slices.json' -delete
  done
done
echo done
