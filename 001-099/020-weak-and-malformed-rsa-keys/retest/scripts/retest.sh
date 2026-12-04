#!/bin/sh
# Retest of lab 020 on the merged fixes. Run from the lab folder (the copy in the scratchpad).
#   sh retest.sh <cdxgen checkout> <folder with the new plugin binary> <step...>
# Sets: release (13.9.0 as shipped), noplugin (13.9.0, plugin not available), fixed (master + plugin of main),
# fixedold (master + the plugin 4.4.0 of the image), fixednoplugin (master, plugin not available).
set -u
export PYTHONDONTWRITEBYTECODE=1
IMG=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
OLDPLUGIN=/opt/cdxgen/node_modules/.pnpm/@cdxgen+cdxgen-plugins-bin-linux-arm64@4.4.0/node_modules/@cdxgen/cdxgen-plugins-bin-linux-arm64/plugins/trustinspector/trustinspector-cdxgen-linux-arm64
NEWPLUGIN=/newplugin/trustinspector-cdxgen-linux-arm64
KINDS='c1 c2 c3 c4 c5 c6 c7 c8'
HERE=$(pwd)
NOTE011="$HERE/../011-what-is-a-cbom"
CDXGEN=$1
BIN=$2
shift 2

clean() { rm -f "$HERE"/work/js-app.atom; find "$HERE/work" -maxdepth 1 -name '*.slices.json' -delete; }

# scan <set> <folder> <output name> [extra docker options]
scan() {
  set_=$1; dir=$2; out=$3
  log="$HERE/work/log-${out%.json}.txt"
  case "$set_" in
    release)
      docker run --rm --network none -v "$dir:/app:ro" -v "$HERE/work:/out" "$IMG" \
        --include-crypto --spec-version 1.7 -o "/out/$out" /app > "$log" 2>&1 ;;
    noplugin)
      docker run --rm --network none -e TRUSTINSPECTOR_CMD=/nonexistent/trustinspector -v "$dir:/app:ro" -v "$HERE/work:/out" "$IMG" \
        --include-crypto --spec-version 1.7 -o "/out/$out" /app > "$log" 2>&1 ;;
    fixed)
      docker run --rm --network none -e TRUSTINSPECTOR_CMD=$NEWPLUGIN -v "$BIN:/newplugin:ro" -v "$CDXGEN:/src:ro" -v "$dir:/app:ro" -v "$HERE/work:/out" \
        -v "$NOTE011/merged-fix:/merged-fix:ro" --entrypoint sh "$IMG" /merged-fix/run.sh "/out/$out" > "$log" 2>&1 ;;
    fixedold)
      docker run --rm --network none -v "$CDXGEN:/src:ro" -v "$dir:/app:ro" -v "$HERE/work:/out" \
        -v "$NOTE011/merged-fix:/merged-fix:ro" --entrypoint sh "$IMG" /merged-fix/run.sh "/out/$out" > "$log" 2>&1 ;;
    fixednoplugin)
      docker run --rm --network none -e TRUSTINSPECTOR_CMD=/nonexistent/trustinspector -v "$CDXGEN:/src:ro" -v "$dir:/app:ro" -v "$HERE/work:/out" \
        -v "$NOTE011/merged-fix:/merged-fix:ro" --entrypoint sh "$IMG" /merged-fix/run.sh "/out/$out" > "$log" 2>&1 ;;
  esac
  echo "$set_ $(basename "$dir"): exit $?, $(jq '.components | length' "$HERE/work/$out" 2>/dev/null || echo 'no file') entries"
  clean
}

for step in "$@"; do
  case "$step" in
    readers)
      python3 -I readers.py 2>&1 | grep -v -E 'UserWarning|load_der_pkcs7'
      docker run --rm --network none -v "$HERE:/lab:ro" -w /lab --entrypoint node "$IMG" readers-node.mjs > work/readers-node.json
      echo "node: $(jq length work/readers-node.json) files"
      (cd grid && find . -type f ! -name manifest.json | sort | sed 's#^\./#/app/#') > work/filelist.txt
      docker run --rm -i --network none -v "$HERE/grid:/app:ro" --entrypoint "$OLDPLUGIN" "$IMG" certs --stdin < work/filelist.txt > work/trustinspector.json 2> work/trustinspector.err
      echo "plugin 4.4.0: exit $?, $(jq '.materials | length' work/trustinspector.json) materials, $(wc -l < work/trustinspector.err | tr -d ' ') lines on stderr"
      docker run --rm -i --network none -v "$BIN:/newplugin:ro" -v "$HERE/grid:/app:ro" --entrypoint "$NEWPLUGIN" "$IMG" certs --stdin < work/filelist.txt > work/trustinspector-new.json 2> work/trustinspector-new.err
      echo "plugin of main: exit $?, $(jq '.materials | length' work/trustinspector-new.json) materials, $(wc -l < work/trustinspector-new.err | tr -d ' ') lines on stderr"
      docker run --rm --network none -v "$HERE:/lab:ro" -w /lab --entrypoint node "$IMG" js-reader.mjs /opt/cdxgen/lib/inventory/certificates.js > work/js-reader.json
      echo "js reader 13.9.0: $(jq length work/js-reader.json) files" ;;
    release|noplugin|fixed|fixedold|fixednoplugin)
      for c in $KINDS; do scan "$step" "$HERE/work/by-container/$c" "cbom-$step-$c.json"; done
      scan "$step" "$HERE/extra" "cbom-extra-$step.json" ;;
    validate)
      total=0; valid=0
      for f in "$HERE"/work/cbom-*.json; do
        total=$((total + 1))
        docker run --rm --network none --entrypoint cdx-validate -v "$HERE/work:/out:ro" "$IMG" -i "/out/$(basename "$f")" --no-deep --strict 2>/dev/null \
          | grep -q 'schemaValid=true' && valid=$((valid + 1)) || echo "$(basename "$f"): NOT VALID"
      done
      echo "schemaValid=true for $valid of $total files" ;;
  esac
done
