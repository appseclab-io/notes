#!/bin/sh
# The smallest files that show what the lab of note 020 found in cdxgen: a certificate that Go's parser refuses
# is left out of the CBOM without a word, takes a whole PKCS #12 truststore with it, and is never offered to the
# JavaScript reader that ships in cdxgen and reads it. Every file but one is made here with openssl; the one,
# fixtures/no-null.crt, is a certificate openssl cannot write and does verify.
#
# Run it from this folder:
#   sh run.sh /path/to/cdxgen > results.txt 2>&1
# The path is a checkout of https://github.com/cdxgen/cdxgen at the commit named below as MERGED; without it the
# master is left out. It needs Docker, jq, Python 3, OpenSSL 3.2 or later at /opt/homebrew/bin/openssl, and the
# lab of note 011 three folders up. Every container runs with the network off and the scanned folder read-only.
# No private key is written: every key goes to /dev/null.
set -u

IMG=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
MERGED=bf8361d7914ce18865317d9f825077b65e5f7d66
OPENSSL=/opt/homebrew/bin/openssl

HERE=$(pwd)
WORK="$HERE/work"
NOTE011="$HERE/../../../011-what-is-a-cbom"
CDXGEN=${1:-}
SCANS='release noplugin'
if [ -n "$CDXGEN" ] && [ "$(git -C "$CDXGEN" rev-parse HEAD 2>/dev/null)" = "$MERGED" ]; then
  SCANS='release merged noplugin'
fi

step() {
  echo
  echo "== $1"
}

# certificate <folder/file> <common name> [extra openssl options]: a self-signed RSA-2048 certificate, no key kept
certificate() {
  out=$1
  cn=$2
  shift 2
  mkdir -p "$(dirname "$WORK/$out")"
  "$OPENSSL" req -x509 -newkey rsa:2048 -nodes -keyout /dev/null "$@" -subj "/CN=$cn" -days 30 -out "$WORK/$out" 2>/dev/null
}

scan() {
  case "$1" in
    release)
      docker run --rm --network none -v "$2:/app:ro" -v "$WORK:/out" "$IMG" \
        --include-crypto --spec-version 1.7 -o "/out/$3" /app > /dev/null 2>&1 ;;
    noplugin)
      docker run --rm --network none -e TRUSTINSPECTOR_CMD=/nonexistent/trustinspector -v "$2:/app:ro" -v "$WORK:/out" "$IMG" \
        --include-crypto --spec-version 1.7 -o "/out/$3" /app > /dev/null 2>&1 ;;
    merged)
      docker run --rm --network none -v "$CDXGEN:/src:ro" -v "$2:/app:ro" -v "$WORK:/out" \
        -v "$NOTE011/merged-fix:/merged-fix:ro" --entrypoint sh "$IMG" /merged-fix/run.sh "/out/$3" > /dev/null 2>&1 ;;
  esac
  rm -f "$WORK"/js-app.atom "$WORK"/*.slices.json
}

step "Versions"
date -u '+Run on %d %b %Y, %H:%M UTC'
docker image inspect "$IMG" --format 'image {{index .RepoDigests 0}}'
docker run --rm --network none --entrypoint sh "$IMG" -c 'echo "cdxgen $(node -p "require(\"/opt/cdxgen/package.json\").version"), Node.js $(node --version)"'
docker run --rm --network none --entrypoint sh "$IMG" -c 'd=$(find /opt/cdxgen/node_modules/.pnpm -maxdepth 1 -name "@cdxgen+cdxgen-plugins-bin-linux-arm64@*" | head -1); s=$(find "$d" -name "sbom-trustinspector-postbuild.cdx.json" | head -1); echo "certificate plugin: trustinspector, from ${d##*/}, built with $(grep -m1 -o -E "go1\.[0-9]+(\.[0-9]+)?" "$s")"'
"$OPENSSL" version | cut -d'(' -f1
case "$SCANS" in
  *merged*) git -C "$CDXGEN" log -1 --date=format:'%d %b %Y' --format='master: commit %h of %cd, %s' "$MERGED" ;;
  *) echo "No checkout of cdxgen at commit $MERGED was given: the master was not run." ;;
esac

rm -rf "$WORK"
mkdir -p "$WORK/cases"
step "1. The files: seven folders, each scanned alone"
certificate cases/a-good/good.crt a-good
certificate cases/b-exponent/refused.crt b-refused-exponent -pkeyopt rsa_keygen_pubexp:18446744073709551617
mkdir -p "$WORK/cases/c-no-null" && cp fixtures/no-null.crt "$WORK/cases/c-no-null/no-null.crt"
certificate tmp/d-refused.crt d-refused -pkeyopt rsa_keygen_pubexp:18446744073709551617
certificate tmp/d-good.crt d-good
mkdir -p "$WORK/cases/d-chain" "$WORK/cases/e-p7b" "$WORK/cases/f-p12" "$WORK/cases/g-p12-control"
cat "$WORK/tmp/d-refused.crt" "$WORK/tmp/d-good.crt" > "$WORK/cases/d-chain/chain.pem"
certificate tmp/e-refused.crt e-refused -pkeyopt rsa_keygen_pubexp:18446744073709551617
certificate tmp/e-good.crt e-good
cat "$WORK/tmp/e-refused.crt" "$WORK/tmp/e-good.crt" > "$WORK/tmp/e-both.pem"
"$OPENSSL" crl2pkcs7 -nocrl -certfile "$WORK/tmp/e-both.pem" -outform DER -out "$WORK/cases/e-p7b/bundle.p7b"
certificate tmp/f-refused.crt f-refused -pkeyopt rsa_keygen_pubexp:18446744073709551617
certificate tmp/f-good.crt f-good
cat "$WORK/tmp/f-refused.crt" "$WORK/tmp/f-good.crt" > "$WORK/tmp/f-both.pem"
"$OPENSSL" pkcs12 -export -nokeys -jdktrust anyExtendedKeyUsage -in "$WORK/tmp/f-both.pem" -passout pass:changeit -out "$WORK/cases/f-p12/truststore.p12"
certificate tmp/g-good-1.crt g-good-1
certificate tmp/g-good-2.crt g-good-2
cat "$WORK/tmp/g-good-1.crt" "$WORK/tmp/g-good-2.crt" > "$WORK/tmp/g-both.pem"
"$OPENSSL" pkcs12 -export -nokeys -jdktrust anyExtendedKeyUsage -in "$WORK/tmp/g-both.pem" -passout pass:changeit -out "$WORK/cases/g-p12-control/truststore.p12"
chmod -R a+rX "$WORK/cases"
echo "a-good/good.crt                 one certificate, exponent 65,537"
echo "b-exponent/refused.crt          one certificate, exponent 2^64 + 1"
echo "c-no-null/no-null.crt           one certificate, rsaEncryption with no NULL parameters (fixtures/no-null.crt)"
echo "d-chain/chain.pem               d-refused (exponent 2^64 + 1), then d-good"
echo "e-p7b/bundle.p7b                e-refused and e-good in a PKCS #7 bundle"
echo "f-p12/truststore.p12            f-refused and f-good in a PKCS #12 truststore, password changeit"
echo "g-p12-control/truststore.p12    g-good-1 and g-good-2 in a PKCS #12 truststore"

step "2. Each certificate is valid: openssl verify, each as its own issuer, and what openssl prints of the two keys"
for f in cases/a-good/good.crt cases/b-exponent/refused.crt cases/c-no-null/no-null.crt tmp/d-refused.crt tmp/e-refused.crt tmp/f-refused.crt; do
  printf '%-32s ' "$f"
  "$OPENSSL" verify -CAfile "$WORK/$f" "$WORK/$f" 2>&1 | sed 's/.*: //'
done
echo "b-exponent/refused.crt, as openssl x509 -text prints it: $("$OPENSSL" x509 -in "$WORK/cases/b-exponent/refused.crt" -noout -text | grep -A1 Exponent | tr -d ' \n')   (2^64 + 1)"
echo "c-no-null/no-null.crt, the key's algorithm identifier and what follows it:"
"$OPENSSL" x509 -in "$WORK/cases/c-no-null/no-null.crt" -outform DER | "$OPENSSL" asn1parse -inform DER | grep -A1 'rsaEncryption' | sed 's/^/  /'
echo "a-good/good.crt, the same two lines:"
"$OPENSSL" x509 -in "$WORK/cases/a-good/good.crt" -outform DER | "$OPENSSL" asn1parse -inform DER | grep -A1 ':rsaEncryption' | sed 's/^/  /'

step "3. What each CBOM lists"
for scan in $SCANS; do
  for dir in "$WORK"/cases/*/; do
    scan "$scan" "${dir%/}" "cbom-$scan-$(basename "$dir").json"
  done
done
python3 -I read-cases.py "$WORK" $SCANS

step "4. What the scan says about it: 13.9.0 in debug mode, on the two single certificates it leaves out"
mkdir -p "$WORK/left-out"
cp "$WORK/cases/b-exponent/refused.crt" "$WORK/cases/c-no-null/no-null.crt" "$WORK/left-out/"
docker run --rm --network none -e CDXGEN_DEBUG_MODE=debug -v "$WORK/left-out:/app:ro" -v "$WORK:/out" "$IMG" \
  --include-crypto --spec-version 1.7 -o /out/debug.json /app > "$WORK/debug.log" 2>&1
echo "certificates in its CBOM: $(jq '[.components[] | select(.cryptoProperties.assetType == "certificate")] | length' "$WORK/debug.json")"
echo "lines of output: $(wc -l < "$WORK/debug.log" | tr -d ' '); lines that name either file: $(grep -c -E 'refused\.crt|no-null\.crt' "$WORK/debug.log")"
# The output ends with a table whose cells wrap; activities.awk of lab 019 joins each activity on one line.
awk -F'|' -f "$HERE/../../../019-weak-rsa-2048-keys/activities.awk" "$WORK/debug.log" > "$WORK/activities.tsv"
echo "activities in the summary: $(grep -o -E '[0-9]+ completed +[0-9]+ blocked +[0-9]+ failed' "$WORK/debug.log" | tr -s ' ')"
awk -F'\t' '$3 == "execute" && $4 ~ /trustinspector/ {n = split($4, part, "/"); print "the certificate plugin: " $3 " " part[n] " -> " $5}' "$WORK/activities.tsv"
awk -F'\t' '$5 == "failed" {print "failed: " $2 " " $3 " " $4}' "$WORK/activities.tsv"

step "5. cdxgen's own reader on the same files: classifyCryptoFile of lib/inventory/certificates.js, in the image"
docker run --rm --network none -v "$WORK/cases:/cases:ro" --entrypoint node "$IMG" --input-type=module -e '
import { readFileSync, readdirSync } from "node:fs";
const { classifyCryptoFile, certRecordFromDer } = await import("/opt/cdxgen/lib/inventory/certificates.js");
for (const dir of readdirSync("/cases").sort()) {
  for (const file of readdirSync(`/cases/${dir}`).sort()) {
    const c = classifyCryptoFile(readFileSync(`/cases/${dir}/${file}`));
    const subjects = c.kind === "certificates" ? c.ders.map((d) => certRecordFromDer(d)?.subject ?? "no record").join(", ") : "";
    console.log(`${(dir + "/" + file).padEnd(30)} ${c.kind}${c.format ? " " + c.format : ""}${subjects ? ": " + subjects : ""}`);
  }
}'

step "6. The reproduction of the report, run as printed, in an empty folder"
mkdir -p "$WORK/as-printed"
echo "(only what the jq commands print is kept: the certificates with the plugin, the property of truststore.p12, then"
echo " the certificates without the plugin)"
(cd "$WORK/as-printed" && PATH="$(dirname "$OPENSSL"):$PATH" sh "$HERE/reproduce.sh" 2>/dev/null | grep -v -E '^[|+]|^Skipping|cryptographic-asset in|^$')
rm -rf "$WORK/as-printed"

step "7. Schema check of the CBOMs, and how many components the two empty ones have"
total=0
valid=0
for f in "$WORK"/cbom-*.json; do
  total=$((total + 1))
  docker run --rm --network none --entrypoint cdx-validate -v "$WORK:/out:ro" "$IMG" -i "/out/$(basename "$f")" --no-deep --strict 2>/dev/null \
    | grep -q 'schemaValid=true' && valid=$((valid + 1))
done
echo "schemaValid=true for $valid of $total files"
for c in b-exponent c-no-null; do
  echo "13.9.0, $c: $(jq '.components | length' "$WORK/cbom-release-$c.json") components"
done
echo "13.9.0 with the plugin not available, e-p7b: $(jq '.components | length' "$WORK/cbom-noplugin-e-p7b.json") components"
mkdir -p "$HERE/cboms"
cp "$WORK"/cbom-*.json "$HERE/cboms/"
