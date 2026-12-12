#!/bin/sh
# Lab 022: composite ML-DSA or independent parallel signatures in a CBOM.
# Builds the grid (two CAs, three TSAs, fifteen detached CMS files (four with the RFC 5752 attribute: complete, stripped, mixed digests, one hash corrupted) and six PDFs, each set with one unsigned control), checks it with the oracle,
# runs nine deliberate errors through the oracle, then scans files/ with cdxgen 13.9.0, the cdxgen master at SOURCE and CBOMkit-theia.
#
#   sh run.sh /path/to/cdxgen-checkout > results.txt 2>&1
#
# Without the checkout (at SOURCE, with npm ci done) the master is left out.
# Every scanner container runs with the network off.
HERE=$(cd "$(dirname "$0")" && pwd)
cd "$HERE" || exit 1
CDXGEN=${1:-}
SOURCE=cdb9f7ae7
IMG=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
THEIA=ghcr.io/cbomkit/cbomkit-theia@sha256:a8ff14d704bee22b3b870555c9178ca82d2318320e5ed759ebfd8e30b6fa6981
M=${M2:-$HOME/.m2/repository}/org/bouncycastle
CP=$M/bcprov-jdk18on/1.87/bcprov-jdk18on-1.87.jar:$M/bcpkix-jdk18on/1.87/bcpkix-jdk18on-1.87.jar:$M/bcutil-jdk18on/1.87/bcutil-jdk18on-1.87.jar
R=${M2:-$HOME/.m2/repository}
CP=$CP:$R/org/apache/pdfbox/pdfbox/3.0.8/pdfbox-3.0.8.jar:$R/org/apache/pdfbox/pdfbox-io/3.0.8/pdfbox-io-3.0.8.jar:$R/org/apache/pdfbox/fontbox/3.0.8/fontbox-3.0.8.jar:$R/commons-logging/commons-logging/1.2/commons-logging-1.2.jar
OPENSSL=${OPENSSL:-/opt/homebrew/bin/openssl}

echo "== Versions"
java -version 2>&1 | head -1
echo "BouncyCastle 1.87 (bcprov, bcpkix, bcutil), Apache PDFBox 3.0.8"
"$OPENSSL" version
docker image inspect "$THEIA" --format 'CBOMkit-theia {{index .RepoDigests 0}}'
echo

echo "== Grid and oracle (BouncyCastle)"
rm -rf files cboms work && mkdir -p cboms work
java -cp "$CP" Make.java files 2> work/make.err || { cat work/make.err; exit 1; }
java -cp "$CP" Oracle.java files truth.tsv 2>/dev/null || exit 1
echo
echo "== The oracle must catch nine deliberate errors in a copy of truth.tsv"
for m in 's/^(p2[^\t]*\tee-mldsa65\t[^\t]*\t)2.16.840.1.101.3.4.2.3/${1}2.16.840.1.101.3.4.2.1/' \
         's/^(p4[^\t]*\tee-mldsa65-by-classic-ca\t[^\t]*\t[^\t]*\t)ca-classic-p384/${1}ca-pq-mldsa87/' \
         's/^(p3[^\t]*\tee-slhdsa-sha2-128s\t.*\t)tsa-p256[^\t]*/${1}-/' \
         '$_="" if /^p1[^\t]*\tee-mldsa65\t/' \
         '$_="" if /^pdf-p3[^\t]*\tee-mldsa65\t/' \
         's/^(p5[^\t]*\tee-slhdsa-sha2-128s\t.*\t)tsa-mldsa65/${1}tsa-p256/' \
         's/^(m2[^\t]*\tee-mldsa65-one-signer\t.*\t)ms:2\/1:1$/${1}ms:2\/2:2/' \
         's/^(m1[^\t]*\tee-ecdsa-p256-one-signer\t.*\t)ms:2\/2:2$/${1}-/' \
         's/^(m4[^\t]*\tee-ecdsa-p256-one-signer\t.*\t)ms:2\/2:1$/${1}ms:2\/2:2/'; do
  perl -pe "$m" truth.tsv > work/mutated.tsv
  if cmp -s truth.tsv work/mutated.tsv; then echo "mutation changed nothing: $m"; exit 1; fi
  if java -cp "$CP" Oracle.java files work/mutated.tsv > work/mutated.out 2>/dev/null; then echo "NOT caught: $m"; exit 1; fi
  echo "caught ($(tail -1 work/mutated.out)): $m"
done
echo
echo "== Second check: OpenSSL cms -verify"
cat files/certs/ca-*.crt > work/cas.pem
for f in files/signatures/*.p7s; do
  r=$("$OPENSSL" cms -verify -binary -inform DER -in "$f" -content files/signatures/doc.txt -CAfile work/cas.pem -purpose any -out /dev/null 2>&1 | tail -1 | sed 's/^[0-9A-F]*:error:[0-9A-F]*://')
  echo "$(basename "$f"): $r"
done
for f in files/pdf/*.pdf; do
  b=work/$(basename "$f" .pdf)
  python3 -I pdf-extract.py "$f" "$b" > work/extract.out
  [ -s work/extract.out ] || { echo "$(basename "$f"): no signature"; continue; }
  while read -r part rest; do
    r=$("$OPENSSL" cms -verify -binary -inform DER -in "$part.p7s" -content "$part.content" -CAfile work/cas.pem -purpose any -out /dev/null 2>&1 | tail -1 | sed 's/^[0-9A-F]*:error:[0-9A-F]*://')
    echo "$(basename "$part") $rest: $r"
  done < work/extract.out
done
echo

docker run --rm --network none -v "$HERE/files:/app:ro" -v "$HERE/cboms:/out" "$IMG" \
  --include-crypto --spec-version 1.7 -o /out/cbom-release.json /app > work/release.log 2>&1
if [ -n "$CDXGEN" ] && [ "$(git -C "$CDXGEN" rev-parse --short=9 HEAD 2>/dev/null)" = "$SOURCE" ]; then
  docker run --rm --network none -v "$CDXGEN:/opt/cdxgen-src:ro" -v "$HERE/files:/app:ro" -v "$HERE/cboms:/out" --entrypoint node "$IMG" \
    /opt/cdxgen-src/bin/cdxgen.js --include-crypto --spec-version 1.7 --no-progress --color never -o /out/cbom-master.json /app > work/master.log 2>&1
  echo "cdxgen master: commit $SOURCE"
else
  echo "No checkout of cdxgen at $SOURCE: the master is left out."
fi
docker run --rm --network none -v "$HERE/files:/scan:ro" "$THEIA" dir /scan > cboms/cbom-theia.json 2> work/theia.log
echo
python3 -I read-cboms.py truth.json cboms
python3 -I seen-csv.py truth.json cboms > seen.csv
