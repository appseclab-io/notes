#!/bin/sh
# Runs every case once and checks what it did, checks the oracle itself, then scans
# the lab three ways (cases/ alone, files/ alone, both together) with cdxgen 13.9.0
# and with the cdxgen source at the commit named below as SOURCE (its master on the
# day of the run, in no release). It prints what each scan says of each case, how
# the entries change when a certificate sits beside the code, and what each CBOM
# answers to "is anything below the highest level?". Every container runs with
# the network off, and the scanned folder is mounted read-only.
#
# Run it from this folder:
#   sh run.sh /path/to/cdxgen > results.txt 2>&1
# The path is a checkout of https://github.com/cdxgen/cdxgen at SOURCE. It needs
# Docker, jq and git, and the lab of note 011 beside this one: the source runs
# inside the image by that lab's merged-fix/run.sh. It also writes cboms/ and
# verdicts.csv, one line per case.
set -u

IMG=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
SOURCE=bf8361d7914ce18865317d9f825077b65e5f7d66
SHORT=$(printf '%.7s' "$SOURCE")
HERE=$(pwd)
NOTE011="$HERE/../011-what-is-a-cbom"
CDXGEN=${1:-}
WORK="$HERE/work"
QUIET="--disable-warning=MODULE_TYPELESS_PACKAGE_JSON --disable-warning=ExperimentalWarning"

if [ -z "$CDXGEN" ] || [ "$(git -C "$CDXGEN" rev-parse HEAD 2>/dev/null)" != "$SOURCE" ]; then
  echo "usage: sh run.sh /path/to/cdxgen   (a checkout of cdxgen at commit $SOURCE)"
  exit 1
fi
if [ ! -f "$HERE/files/ml-kem-768.crt" ]; then
  echo "files/ is not there: make it with make-files.mjs, inside the image"
  exit 1
fi

step() {
  echo
  echo "== $1"
}

# The scanner may leave its working files beside the output. They are not kept.
clean() {
  for folder in "$HERE/cboms" "$WORK"; do
    rm -f "$folder"/js-app.atom "$folder"/js-callsites.slices.json "$folder"/js-reachables.slices.json "$folder"/js-usages.slices.json
  done
}

counts() {
  jq -r '"  cryptographic entries by asset type: \([.components[] | select(.type == "cryptographic-asset") | .cryptoProperties.assetType] | group_by(.) | map("\(.[0]) \(length)") | join(", "))"' "$1"
}

# node_here <arguments>: the Node.js of the image, in this folder, read-only
node_here() {
  # shellcheck disable=SC2086
  docker run --rm --network none -v "$HERE:/lab:ro" -v "$WORK:/work:ro" -w /lab --entrypoint node "$IMG" $QUIET "$@"
}

# release <folder to scan> <folder for the output> <output> [more arguments of docker run]
release() {
  scanned=$1
  folder=$2
  output=$3
  shift 3
  docker run --rm --network none -v "$scanned:/app:ro" -v "$folder:/out" "$@" "$IMG" \
    --include-crypto --spec-version 1.7 -o "/out/$output" /app
}

# master <folder to scan> <folder for the output> <output> [more arguments of docker run]
master() {
  scanned=$1
  folder=$2
  output=$3
  shift 3
  docker run --rm --network none -v "$CDXGEN:/src:ro" -v "$scanned:/app:ro" -v "$folder:/out" \
    -v "$NOTE011/merged-fix:/merged-fix:ro" "$@" --entrypoint sh "$IMG" /merged-fix/run.sh "/out/$output"
}

# both <folder to scan> <folder for the output> <name>: the folder scanned by the two versions
both() {
  release "$1" "$2" "$3-13.9.0.json" > "$WORK/$3-13.9.0.log" 2>&1
  master "$1" "$2" "$3-$SHORT.json" > "$WORK/$3-$SHORT.log" 2>&1
  clean
}

# alone <name> <file>...: code cases and files of files/ in a folder of their own,
# the cases with the files they read, scanned by the two versions
alone() {
  name=$1
  shift
  rm -rf "$WORK/$name" && mkdir -p "$WORK/$name"
  cp "$HERE/cases/package.json" "$HERE/cases/package-lock.json" "$WORK/$name/"
  for one in "$@"; do
    case $one in
      files/*)
        mkdir -p "$WORK/$name/files" && cp "$HERE/$one" "$WORK/$name/files/"
        ;;
      *)
        from=$(dirname "$HERE/cases/$one")
        cp "$HERE/cases/$one" "$WORK/$name/"
        for shared in settings.js settings.mjs settings.json; do
          [ -f "$from/$shared" ] && cp "$from/$shared" "$WORK/$name/"
        done
        [ -d "$from/lib" ] && cp -R "$from/lib" "$WORK/$name/"
        ;;
    esac
  done
  both "$WORK/$name" "$WORK" "$name"
}

# entries <cbom> <file>: the ML-KEM and ML-DSA algorithm entries that point to the file
entries() {
  jq -r --arg file "$2" '[.components[] | select(.type == "cryptographic-asset" and .cryptoProperties.assetType == "algorithm" and (.name | test("ML-(KEM|DSA)"; "i")) and any(.properties[]?; .name == "cdx:crypto:sourceLocation" and (.value | startswith($file + ":")))) | "\(.name), algorithmFamily \(.cryptoProperties.algorithmProperties.algorithmFamily // "none"), parameterSetIdentifier \(.cryptoProperties.algorithmProperties.parameterSetIdentifier // "none"), nistQuantumSecurityLevel \(.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel // "none")"] | if length == 0 then "no entry of ML-KEM or ML-DSA" else join("; ") end' "$1"
}

# shape <cbom>: each ML-KEM algorithm entry on a line, then where the key entries written at a call link to
shape() {
  out=$(jq -r '
    ([.components[]."bom-ref"]) as $have
    | (.components[] | select(.cryptoProperties.assetType == "algorithm" and (.name | test("ml-kem"; "i")))
        | "    entry \(.name), bom-ref \(."bom-ref"): algorithmFamily \(.cryptoProperties.algorithmProperties.algorithmFamily // "none"), primitive \(.cryptoProperties.algorithmProperties.primitive // "none"), parameterSetIdentifier \(.cryptoProperties.algorithmProperties.parameterSetIdentifier // "none"), nistQuantumSecurityLevel \(.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel // "none"), code files \([.properties[]? | select(.name == "cdx:crypto:sourceLocation")] | length)"),
      ([.components[] | select(.cryptoProperties.assetType == "related-crypto-material" and any(.properties[]?; .name == "cdx:crypto:keyOrigin")) | .cryptoProperties.relatedCryptoMaterialProperties.relatedCryptographicAssets[]? | select(.type == "algorithm") | .ref] | group_by(.) | .[]
        | .[0] as $ref | "    \(length) key entries written at the call link to \($ref), which is \(if ($have | index($ref)) then "in the CBOM" else "NOT in the CBOM" end)")
  ' "$1")
  [ -n "$out" ] && echo "$out" || echo "    no entry of ML-KEM"
}

rm -rf "$WORK" "$HERE/cboms"
mkdir -p "$WORK" "$HERE/cboms"

step "Versions"
date -u '+Run on %d %b %Y, %H:%M UTC'
docker image inspect "$IMG" --format 'image {{index .RepoDigests 0}}'
docker run --rm --network none --entrypoint sh "$IMG" -c 'echo "cdxgen $(node -p "require(\"/opt/cdxgen/package.json\").version"), Node.js $(node --version), OpenSSL $(node -p process.versions.openssl)"'
git -C "$CDXGEN" log -1 --date=format:'%d %b %Y' --format='cdxgen source: commit %h of %cd, %s' "$SOURCE"
jq -r '.cases | "cases/: \(length) code files. In the grid: \([.[] | select(.group == "grid")] | length). Around it: \([.[] | select(.group != "grid" and (.expect.negative | not))] | length) more that use ML-KEM or ML-DSA, and \([.[] | select(.expect.negative)] | length) that name a level without using it"' "$HERE/manifest.json"
jq -r '.cases | "files/: \(length) files, a public key and a certificate for each of six parameter sets"' "$HERE/manifest-files.json"

step "1. Every case, run once and checked with code of our own"
echo "\$ node oracle.mjs --tls-defaults"
node_here oracle.mjs --tls-defaults || {
  echo "The oracle failed a case. Nothing is scanned."
  exit 1
}

step "2. The oracle, given thirteen cases changed on purpose"
echo "\$ node mutants.mjs work/mutants"
# shellcheck disable=SC2086
docker run --rm --network none -v "$HERE:/lab:ro" -v "$WORK:/work" -w /lab --entrypoint node "$IMG" $QUIET mutants.mjs /work/mutants || {
  echo "The oracle did not fail what was changed. Nothing is scanned."
  exit 1
}
rm -rf "$WORK/mutants"

step "3. The scans: the code alone, the files alone, and both together"
echo "13.9.0:  cdxgen --include-crypto --spec-version 1.7 -o <output> <folder>"
echo "$SHORT: node bin/cdxgen.js --include-crypto --spec-version 1.7 -o <output> <folder>   (the source, inside the image)"
mkdir -p "$WORK/files-only" "$WORK/together"
cp -R "$HERE/files" "$WORK/files-only/files"
cp -R "$HERE/cases/." "$WORK/together/"
cp -R "$HERE/files" "$WORK/together/files"
for scan in code files together; do
  case $scan in
    code) scanned="$HERE/cases" ;;
    files) scanned="$WORK/files-only" ;;
    together) scanned="$WORK/together" ;;
  esac
  start=$(date +%s)
  both "$scanned" "$HERE/cboms" "$scan"
  for version in 13.9.0 "$SHORT"; do
    echo "cboms/$scan-$version.json"
    counts "$HERE/cboms/$scan-$version.json"
    echo "  $(grep -o 'Validating BOM.*' "$WORK/$scan-$version.log")"
  done
  echo "  the two scans took $(( $(date +%s) - start )) seconds"
done
grep -E 'The image has|Every dependency|Not running' "$WORK/code-$SHORT.log"
echo "what the scan of the code alone says of its evidence analysis:"
for version in 13.9.0 "$SHORT"; do
  echo "  $version: $(grep -o 'Skipping the evidence analysis.*' "$WORK/code-$version.log" || echo 'nothing')"
done

step "4. The code alone: what each scan says of each case"
echo "\$ node read-matrix.mjs cboms/code-13.9.0.json cboms/code-$SHORT.json 13.9.0 $SHORT --code"
node_here read-matrix.mjs cboms/code-13.9.0.json "cboms/code-$SHORT.json" 13.9.0 "$SHORT" --code
node_here read-matrix.mjs cboms/code-13.9.0.json "cboms/code-$SHORT.json" 13.9.0 "$SHORT" --code --csv > "$HERE/verdicts.csv"
echo
echo "verdicts.csv: $(( $(wc -l < "$HERE/verdicts.csv") - 1 )) lines, one per code file"

step "5. The files alone: a public key and a certificate for each parameter set"
echo "\$ node read-matrix.mjs cboms/files-13.9.0.json cboms/files-$SHORT.json 13.9.0 $SHORT --files"
node_here read-matrix.mjs cboms/files-13.9.0.json "cboms/files-$SHORT.json" 13.9.0 "$SHORT" --files
echo
echo "the property cdx:crypto:algorithm of each certificate entry:"
for version in 13.9.0 "$SHORT"; do
  jq -r --arg label "$version" '.components[] | select(.cryptoProperties.assetType == "certificate") | "\($label)  \(.cryptoProperties.certificateProperties.subjectName): \([.properties[] | select(.name == "cdx:crypto:algorithm") | .value] | join(", "))"' "$HERE/cboms/files-$version.json" | sort
done

step "6. Both together: the same code, with the certificates beside it"
echo "\$ node shapes.mjs <the six CBOMs>"
node_here shapes.mjs "code, 13.9.0=cboms/code-13.9.0.json" "files, 13.9.0=cboms/files-13.9.0.json" "together, 13.9.0=cboms/together-13.9.0.json" \
  "code, $SHORT=cboms/code-$SHORT.json" "files, $SHORT=cboms/files-$SHORT.json" "together, $SHORT=cboms/together-$SHORT.json"
echo
echo "\$ node read-matrix.mjs cboms/together-13.9.0.json cboms/together-$SHORT.json 13.9.0 $SHORT --summary"
node_here read-matrix.mjs cboms/together-13.9.0.json "cboms/together-$SHORT.json" 13.9.0 "$SHORT" --summary
echo
echo "verdicts of the code files that are not the same in the scan of the code alone and in the scan of both together:"
node_here read-matrix.mjs cboms/together-13.9.0.json "cboms/together-$SHORT.json" 13.9.0 "$SHORT" --csv > "$WORK/together.csv"
for column in 7 8; do
  [ "$column" = 7 ] && label=13.9.0 || label=$SHORT
  cut -d, -f1,"$column" "$HERE/verdicts.csv" | sort > "$WORK/code.verdicts"
  grep -v '^"files/' "$WORK/together.csv" | cut -d, -f1,"$column" | sort > "$WORK/together.verdicts"
  echo "  $label: $(comm -3 "$WORK/code.verdicts" "$WORK/together.verdicts" | wc -l | tr -d ' ')"
done

step "7. What makes the entry change: one call, scanned alone and with one more file beside it"
echo "the call: cases/grid/ml-kem-768/control--literal.js, crypto.generateKeyPairSync('ml-kem-768')"
number=0
for extra in "" files/ml-kem-768.pub files/ml-kem-768.crt files/ml-kem-512.crt; do
  number=$(( number + 1 ))
  # shellcheck disable=SC2086
  alone "beside$number" grid/ml-kem-768/control--literal.js $extra
  echo "${extra:+the call and }${extra:-the call alone}"
  for version in 13.9.0 "$SHORT"; do
    echo "  $version"
    shape "$WORK/beside$number-$version.json"
  done
done

step "8. One question, asked of each CBOM four ways"
for scan in code together; do
  for version in 13.9.0 "$SHORT"; do
    [ "$scan" = code ] && option=--code || option=
    echo "\$ node policy.mjs cboms/$scan-$version.json \"$scan, $version\" $option"
    # shellcheck disable=SC2086
    node_here policy.mjs "cboms/$scan-$version.json" "the scan of $scan, $version" $option
    echo
  done
done

step "9. Eight cases scanned alone: the other code in the folder changes nothing"
for one in grid/ml-kem-768/control--literal.js grid/ml-kem-512/by-name--constant.js grid/ml-kem-1024/esm-default--standard-spelling.mjs grid/ml-kem-512/control--environment-other-default.js \
  grid/ml-kem-1024/kept--literal.js grid/ml-kem-768/control--template-number.js webcrypto/ml-kem-768/global-this.js tls/x25519mlkem768--server-option.js; do
  alone one "$one"
  file=$(basename "$one")
  echo "$one"
  for version in 13.9.0 "$SHORT"; do
    printf '  %s  alone: %s\n' "$version" "$(entries "$WORK/one-$version.json" "$file")"
    printf '  %s  in cases/: %s\n' "$version" "$(entries "$HERE/cboms/code-$version.json" "$one")"
  done
done

step "10. A name written in the call and a default of another level: what tells their entries apart"
# The entry of ml-kem-768 from a file that writes 'ml-kem-768' in the call, and from a file
# that runs ML-KEM-1024 and has 'ml-kem-768' as the default of an environment variable.
bare() {
  jq -S -c '[.components[] | select(.type == "cryptographic-asset" and (.name | ascii_downcase) == "ml-kem-768") | del(.evidence) | .properties |= [.[] | select(.name | test("sourceLocation|SrcFile|occurrences") | not)]]' "$1"
}
alone literal grid/ml-kem-768/control--literal.js
alone default grid/ml-kem-1024/control--environment-other-default.js
for version in 13.9.0 "$SHORT"; do
  if [ "$(bare "$WORK/literal-$version.json")" = "$(bare "$WORK/default-$version.json")" ]; then
    echo "$version: the two entries are the same, the place aside"
  else
    echo "$version: the two entries differ"
    bare "$WORK/literal-$version.json"
    bare "$WORK/default-$version.json"
  fi
done
echo "the entry of the default, without its place ($SHORT):"
bare "$WORK/default-$SHORT.json"

step "11. Calls the scanner cannot read: what the debug output says of them"
rm -rf "$WORK/quiet" && mkdir -p "$WORK/quiet"
cp "$HERE/cases/package.json" "$HERE/cases/package-lock.json" "$WORK/quiet/"
cp "$HERE/cases/grid/ml-kem-512/control--literal.js" "$HERE/cases/grid/ml-kem-512/kept--literal.js" "$HERE/cases/grid/ml-kem-512/control--template-number.js" "$HERE/cases/tls/mlkem512--server-option.js" "$WORK/quiet/"
echo "\$ CDXGEN_DEBUG_MODE=debug node bin/cdxgen.js --include-crypto --spec-version 1.7 <one case that is read and three that are not>"
master "$WORK/quiet" "$WORK" quiet.json -e CDXGEN_DEBUG_MODE=debug > "$WORK/quiet.log" 2>&1
clean
for file in control--literal.js kept--literal.js control--template-number.js mlkem512--server-option.js; do
  printf '%s: %s\n' "$file" "$(entries "$WORK/quiet.json" "$file")"
done
echo "lines of the debug output: $(wc -l < "$WORK/quiet.log" | tr -d ' ')"
for name in control--literal.js kept--literal.js control--template-number.js mlkem512--server-option.js generateKeyPairSync ecdhCurve ml-kem; do
  printf 'lines of the debug output that have "%s": %s\n' "$name" "$(grep -c -i -F -e "$name" "$WORK/quiet.log")"
done
echo "lines of the debug output about a skipped or unresolved name: $(grep -c -i -E 'skipped [0-9]+ detected|unresolved|could not resolve' "$WORK/quiet.log")"

rm -rf "$WORK"
