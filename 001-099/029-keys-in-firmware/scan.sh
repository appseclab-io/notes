#!/bin/sh
# Scans the synthetic firmware of generate.py. Every container runs with the network off.
# Targets: the unpacked tree (work/rootfs) and each of the ten images alone in a folder.
# Writes out/<scanner>-<target>.json (secret scanners: the match replaced by its SHA-256, see
# hashfield.py) and work/scan/*.log.
#   sh scan.sh            (after: docker run ... generate.py /lab/work)
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
# Current releases, and the versions of the first scans (13 Dec 2026), on the same keys.
CDXGEN=ghcr.io/cdxgen/cdxgen:v13.12.0-arm64
CDXGEN_OLD=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
THEIA=ghcr.io/cbomkit/cbomkit-theia@sha256:97ccaa5c0dea08a324b873b9a1bbbe3e639e3fa47e8c163e9292b70faed54314
THEIA_OLD=ghcr.io/cbomkit/cbomkit-theia@sha256:a8ff14d704bee22b3b870555c9178ca82d2318320e5ed759ebfd8e30b6fa6981
TRUFFLEHOG=trufflesecurity/trufflehog@sha256:9c7a8325d43a4af2960d3f21d61a08981d8a1bf0542e007efa2e47097e386452
GITLEAKS=zricethezav/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f
# CBOMkit 3.0.0 (31 Dec 2026): the release's linux-arm64 bundle, unpacked, run in a plain Debian image (run.sh unpacks it).
CK3=$HERE/work/ck3/cbomkit
CK3_BASE=debian@sha256:353279db7fe205451ab3aaf24621c31ce51c344b72fc8a1e9e8003dc03833747  # trixie-slim
OPENCBOM=${OPENCBOM:-$HERE/../../../tools/opencbom}
W=$HERE/work
OUT=$HERE/out
rm -rf "$OUT" "$W/scan" "$W/targets" && mkdir -p "$OUT" "$W/scan" "$W/targets/rootfs" "$W/raw"
cp -R "$W/rootfs/." "$W/targets/rootfs/"
for f in "$W"/images/*; do b=$(basename "$f"); mkdir -p "$W/targets/$b"; cp "$f" "$W/targets/$b/"; done
log() { echo "$1: exit $2" >> "$W/scan/exits.txt"; }

scan_target() {
  t=$1
  for mode in universal rootfs; do
    docker run --rm --network none -v "$W/targets/$t:/scan:ro" -v "$OUT:/out" "$CDXGEN" \
      --spec-version 1.7 --no-progress -t $mode --include-crypto -o "/out/cdxgen-$mode-$t.json" /scan \
      > "$W/scan/cdxgen-$mode-$t.log" 2>&1; log "cdxgen-$mode-$t" $?
  done
  for mode in universal rootfs; do
    docker run --rm --network none -v "$W/targets/$t:/scan:ro" -v "$OUT:/out" "$CDXGEN_OLD" \
      --spec-version 1.7 --no-progress -t $mode --include-crypto -o "/out/cdxgen-old-$mode-$t.json" /scan \
      > "$W/scan/cdxgen-old-$mode-$t.log" 2>&1; log "cdxgen-old-$mode-$t" $?
  done
  docker run --rm --network none -v "$W/targets/$t:/scan:ro" "$THEIA" dir /scan \
    > "$OUT/theia-$t.json" 2> "$W/scan/theia-$t.log"; log "theia-$t" $?
  docker run --rm --network none -v "$W/targets/$t:/scan:ro" "$THEIA_OLD" dir /scan \
    > "$OUT/theia-old-$t.json" 2> "$W/scan/theia-old-$t.log"; log "theia-old-$t" $?
  docker run --rm --network none -v "$CK3:/opt/cbomkit:ro" -v "$W/targets/$t:/scan:ro" -v "$OUT:/out" "$CK3_BASE" \
    /opt/cbomkit/bin/cbomkit scan dir --show-skipped -o "/out/cbomkit3-$t.json" /scan \
    > "$W/scan/cbomkit3-$t.log" 2>&1; log "cbomkit3-$t" $?
  docker run --rm --network none -v "$W/targets/$t:/scan:ro" "$TRUFFLEHOG" filesystem /scan --json \
    --no-verification --no-update --results=verified,unknown,unverified \
    > "$W/raw/trufflehog-$t.json" 2> "$W/scan/trufflehog-$t.log"; log "trufflehog-$t" $?
  for depth in 0 8; do
    docker run --rm --network none -v "$W/targets/$t:/scan:ro" -v "$W/raw:/out" "$GITLEAKS" dir /scan \
      --no-banner --exit-code 0 --max-archive-depth $depth --report-format json --report-path "/out/gitleaks-d$depth-$t.json" \
      > "$W/scan/gitleaks-d$depth-$t.log" 2>&1; log "gitleaks-d$depth-$t" $?
  done
}
# The targets do not depend on each other: three at a time.
n=0
for t in $(ls "$W/targets"); do
  scan_target "$t" &
  n=$((n + 1)); [ $((n % 3)) -eq 0 ] && wait
done
wait
# CBOMkit 3 reports only credentials of medium confidence or more by default: once on the tree with all of them.
docker run --rm --network none -v "$CK3:/opt/cbomkit:ro" -v "$W/targets/rootfs:/scan:ro" -v "$OUT:/out" "$CK3_BASE" \
  /opt/cbomkit/bin/cbomkit scan dir --confidence=low -o /out/cbomkit3-low-rootfs.json /scan \
  > "$W/scan/cbomkit3-low-rootfs.log" 2>&1; log cbomkit3-low-rootfs $?
# cdxgen -t os inventories the system it runs on, not the folder: once, on the tree, to show it. Only its
# cryptographic entries are kept: the rest is cdxgen's own image and the machine that ran it.
docker run --rm --network none -v "$W/targets/rootfs:/scan:ro" -v "$W/raw:/out" "$CDXGEN" \
  --spec-version 1.7 --no-progress -t os --include-crypto -o /out/cdxgen-os-rootfs.json /scan \
  > "$W/scan/cdxgen-os-rootfs.log" 2>&1; log cdxgen-os-rootfs $?
jq '{bomFormat, specVersion, metadata: {tools: .metadata.tools}, components: [.components[] | select(.type == "cryptographic-asset")]}' \
  "$W/raw/cdxgen-os-rootfs.json" > "$OUT/cdxgen-os-rootfs.json"
# opencbom reads source code, not files of keys: run once on the tree, as a control.
sandbox-exec -p '(version 1)(allow default)(deny network*)' node "$OPENCBOM/cli/bin/opencbom.mjs" code "$W/targets/rootfs" --json --all \
  > "$OUT/opencbom-code-rootfs.json" 2> "$W/scan/opencbom.log"; log opencbom-code-rootfs $?

# Secret scanners print the secret. Keep file, line, rule and the SHA-256 of what matched.
for f in "$W"/raw/trufflehog-*.json; do
  jq -c 'select(.DetectorName) | {detector: .DetectorName, decoder: .DecoderName, file: .SourceMetadata.Data.Filesystem.file,
    line: .SourceMetadata.Data.Filesystem.line, raw_sha256: (.Raw | @base64), verified: .Verified}' "$f" \
    | python3 "$HERE/hashfield.py" raw_sha256 > "$OUT/$(basename "$f" .json).jsonl"
done
for f in "$W"/raw/gitleaks-*.json; do
  jq -c '.[] | {rule: .RuleID, file: .File, line: .StartLine, secret_sha256: (.Secret | @base64)}' "$f" \
    | python3 "$HERE/hashfield.py" secret_sha256 > "$OUT/$(basename "$f" .json).jsonl"
done
cat "$W/scan/exits.txt"
