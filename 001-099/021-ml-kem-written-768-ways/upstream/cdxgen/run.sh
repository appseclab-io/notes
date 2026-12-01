#!/bin/sh
# The smallest files that show what the lab of note 021 found in cdxgen: an ML-KEM or ML-DSA entry written for
# code has its parameter set only in its name, and gets parameterSetIdentifier and nistQuantumSecurityLevel only
# when a certificate of the same set is in the scanned folder; then it loses algorithmFamily, and on the master
# the key entries of the call point to an entry that is no longer in the CBOM. Also: TLS groups named in code,
# and a default of another level. Every file is made here, with openssl for the ML-DSA certificates, except one:
# fixtures/ml-kem-768.crt, a certificate with an ML-KEM-768 key, from the lab two folders up.
#
# Run it from this folder:
#   sh run.sh /path/to/cdxgen > results.txt 2>&1
# The path is a checkout of https://github.com/cdxgen/cdxgen at the commit named below as MASTER; without it the
# master is left out. It needs Docker, jq, OpenSSL 3.5 or later at /opt/homebrew/bin/openssl (for ML-DSA), and
# the lab of note 011 beside the lab of note 021. Every container runs with the network off and the scanned
# folder read-only. No private key is written: every key goes to /dev/null.
set -u

IMG=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
MASTER=2547b2e7403fa3f5d970b8d6d65c1b18f50b086f
OPENSSL=/opt/homebrew/bin/openssl

HERE=$(pwd)
WORK="$HERE/work"
NOTE011="$HERE/../../../011-what-is-a-cbom"
CDXGEN=${1:-}
SCANS='release'
if [ -n "$CDXGEN" ] && [ "$(git -C "$CDXGEN" rev-parse HEAD 2>/dev/null)" = "$MASTER" ]; then
  SCANS='release master'
fi
FOLDERS='a-code b-code-and-its-certificate c-code-and-another-certificate d-certificate e-kem-code-and-its-certificate f-tls g-default'

step() {
  echo
  echo "== $1"
}

# js <folder> <file> <line of code inside run()>
js() {
  mkdir -p "$WORK/cases/$1"
  printf "const crypto = require('node:crypto');\n\nfunction run() {\n  return %s;\n}\n\nmodule.exports = { run };\n" "$3" > "$WORK/cases/$1/$2"
}

# certificate <folder> <parameter set>: a self-signed ML-DSA certificate, no key kept
certificate() {
  mkdir -p "$WORK/cases/$1"
  "$OPENSSL" req -x509 -newkey "$2" -nodes -keyout /dev/null -subj "/CN=$2" -days 30 -out "$WORK/cases/$1/$2.crt" 2>/dev/null
}

scan() {
  case "$1" in
    release)
      docker run --rm --network none -v "$2:/app:ro" -v "$WORK/cboms:/out" "$IMG" \
        --include-crypto --spec-version 1.7 -o "/out/$3" /app > "$WORK/$3.log" 2>&1 ;;
    master)
      docker run --rm --network none -v "$CDXGEN:/src:ro" -v "$2:/app:ro" -v "$WORK/cboms:/out" \
        -v "$NOTE011/merged-fix:/merged-fix:ro" --entrypoint sh "$IMG" /merged-fix/run.sh "/out/$3" > "$WORK/$3.log" 2>&1 ;;
  esac
  rm -f "$WORK"/cboms/js-app.atom "$WORK"/cboms/*.slices.json
}

# entries <cbom>: each ML-KEM, ML-DSA or other algorithm entry, then where the key entries written at a call point
entries() {
  jq -r '
    ([.components[]."bom-ref"]) as $have
    | (.components[] | select(.cryptoProperties.assetType == "algorithm")
        | "    \(.name): algorithmFamily \(.cryptoProperties.algorithmProperties.algorithmFamily // "-"), primitive \(.cryptoProperties.algorithmProperties.primitive // "-"), parameterSetIdentifier \(.cryptoProperties.algorithmProperties.parameterSetIdentifier // "-"), nistQuantumSecurityLevel \(.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel // "-"); code places \([.properties[]? | select(.name == "cdx:crypto:sourceLocation") | .value] | join(" ") | if . == "" then "-" else . end)"),
      (.components[] | select(.cryptoProperties.assetType == "certificate") | "    certificate \(.name)"),
      ([.components[] | select(.cryptoProperties.assetType == "related-crypto-material" and any(.properties[]?; .name == "cdx:crypto:keyOrigin")) | .cryptoProperties.relatedCryptoMaterialProperties.relatedCryptographicAssets[]? | select(.type == "algorithm") | .ref] | group_by(.) | .[]
        | .[0] as $ref | "    \(length) key entries written at a call link to \($ref): \(if ($have | index($ref)) then "in the CBOM" else "NOT IN THE CBOM" end)")
  ' "$1"
}

step "Versions"
date -u '+Run on %d %b %Y, %H:%M UTC'
docker image inspect "$IMG" --format 'image {{index .RepoDigests 0}}'
docker run --rm --network none --entrypoint sh "$IMG" -c 'echo "cdxgen $(node -p "require(\"/opt/cdxgen/package.json\").version"), Node.js $(node --version), OpenSSL $(node -p process.versions.openssl)"'
"$OPENSSL" version | cut -d'(' -f1
case "$SCANS" in
  *master*) git -C "$CDXGEN" log -1 --date=format:'%d %b %Y' --format='master: commit %h of %cd, %s' "$MASTER" ;;
  *) echo "No checkout of cdxgen at commit $MASTER was given: the master was not run." ;;
esac

rm -rf "$WORK"
mkdir -p "$WORK/cases" "$WORK/cboms"

step "1. The files: seven folders, each scanned alone"
js a-code dsa.js "crypto.generateKeyPairSync('ml-dsa-65')"
js a-code kem.js "crypto.generateKeyPairSync('ml-kem-768')"
cp -R "$WORK/cases/a-code" "$WORK/cases/b-code-and-its-certificate"
certificate b-code-and-its-certificate ml-dsa-65
cp -R "$WORK/cases/a-code" "$WORK/cases/c-code-and-another-certificate"
certificate c-code-and-another-certificate ml-dsa-44
certificate d-certificate ml-dsa-65
js e-kem-code-and-its-certificate kem.js "crypto.generateKeyPairSync('ml-kem-768')"
cp fixtures/ml-kem-768.crt "$WORK/cases/e-kem-code-and-its-certificate/"
mkdir -p "$WORK/cases/f-tls"
printf "const tls = require('node:tls');\n\nfunction run({ key, cert }) {\n  return tls.createServer({ key, cert, ecdhCurve: 'X25519MLKEM768' });\n}\n\nmodule.exports = { run };\n" > "$WORK/cases/f-tls/server.js"
printf "const tls = require('node:tls');\n\nfunction run({ port, ca }) {\n  return tls.connect({ host: '127.0.0.1', port, ca, ecdhCurve: 'SecP384r1MLKEM1024' });\n}\n\nmodule.exports = { run };\n" > "$WORK/cases/f-tls/client.js"
js g-default literal.js "crypto.generateKeyPairSync('ml-kem-1024')"
js g-default default.js "crypto.generateKeyPairSync(process.env.KEM_ALGORITHM || 'ml-kem-1024')"
for folder in $FOLDERS; do
  echo "$folder: $(cd "$WORK/cases/$folder" && ls | tr '\n' ' ')"
done
echo "every ML-DSA certificate, checked against itself:"
for crt in "$WORK"/cases/*/ml-dsa-*.crt; do
  printf '  %s: %s, key %s\n' "${crt#"$WORK"/cases/}" "$("$OPENSSL" verify -CAfile "$crt" "$crt" 2>&1 | sed 's/.*: //')" "$("$OPENSSL" x509 -in "$crt" -noout -text | sed -n 's/.*Public Key Algorithm: //p')"
done
echo "  (fixtures/ml-kem-768.crt is signed by the lab's ML-DSA-65 certificate, files/ml-dsa-65.crt two folders up: $("$OPENSSL" verify -CAfile ../../files/ml-dsa-65.crt fixtures/ml-kem-768.crt 2>&1 | sed 's/.*: //'))"
echo "the private keys on disk: $(grep -l 'PRIVATE KEY' -r "$WORK/cases" | wc -l | tr -d ' ')"

step "2. What each CBOM holds"
for folder in $FOLDERS; do
  echo "$folder"
  for version in $SCANS; do
    scan "$version" "$WORK/cases/$folder" "$folder-$version.json"
    echo "  $version ($(grep -o 'Validating BOM.*' "$WORK/$folder-$version.json.log" | sed 's/  */ /g'))"
    entries "$WORK/cboms/$folder-$version.json"
  done
done

step "3. The two entries of ml-kem-1024 in g-default, places and source types aside"
for version in $SCANS; do
  bare() {
    jq -S -c --arg file "$2" '[.components[] | select(.cryptoProperties.assetType == "algorithm" and any(.properties[]?; .name == "cdx:crypto:sourceLocation" and (.value | startswith($file + ":"))))] | map(del(.evidence) | .properties |= [.[] | select(.name | test("sourceLocation|SrcFile|occurrences") | not)])' "$1"
  }
  rm -rf "$WORK/one" && mkdir -p "$WORK/one"
  cp "$WORK/cases/g-default/literal.js" "$WORK/one/" && scan "$version" "$WORK/one" "literal-$version.json"
  rm -rf "$WORK/one" && mkdir -p "$WORK/one"
  cp "$WORK/cases/g-default/default.js" "$WORK/one/" && scan "$version" "$WORK/one" "default-$version.json"
  if [ "$(bare "$WORK/cboms/literal-$version.json" literal.js)" = "$(bare "$WORK/cboms/default-$version.json" default.js)" ]; then
    echo "$version: literal.js and default.js, each scanned alone, get the same entry"
  else
    echo "$version: the two entries differ"
  fi
done

step "4. The reproduction printed in the report, as printed"
rm -rf "$WORK/repro" && mkdir -p "$WORK/repro"
cp reproduce.sh "$WORK/repro/"
(cd "$WORK/repro" && PATH="$(dirname "$OPENSSL"):$PATH" sh reproduce.sh 2> stderr.txt)
echo "private keys written: $(grep -l 'PRIVATE KEY' -r "$WORK/repro" --include='*.crt' --include='*.pem' --include='*.js' | wc -l | tr -d ' ')"

step "5. The scanner's own schema check, for every CBOM above"
for log in "$WORK"/*.json.log; do
  grep -q 'Validating BOM.*valid' "$log" && valid=valid || valid=NOT
  echo "$valid $(basename "$log" .log)"
done | sort | uniq -c | awk '{print $1, $2}' | sort | uniq -c | awk '{print "  " $3 ": " $1 " CBOMs"}'

mkdir -p cboms && rm -f cboms/*.json
for folder in $FOLDERS; do
  for version in $SCANS; do cp "$WORK/cboms/$folder-$version.json" cboms/; done
done
echo
echo "cboms/: $(ls cboms | wc -l | tr -d ' ') CBOMs, one per folder and version"
rm -rf "$WORK"
