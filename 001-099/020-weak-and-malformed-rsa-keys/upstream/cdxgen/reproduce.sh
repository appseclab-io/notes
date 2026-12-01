#!/bin/sh
# The reproduction printed in the report, as printed. It needs OpenSSL 3.2 or later (for -jdktrust), Docker and jq,
# and writes no private key. Run it in an empty folder.
mkdir certs
openssl req -x509 -newkey rsa:2048 -nodes -keyout /dev/null \
  -subj /CN=good -days 30 -out certs/good.crt
openssl req -x509 -newkey rsa:2048 -nodes -keyout /dev/null \
  -pkeyopt rsa_keygen_pubexp:18446744073709551617 \
  -subj /CN=refused -days 30 -out certs/refused.crt
openssl req -x509 -newkey rsa:2048 -nodes -keyout /dev/null \
  -subj /CN=good-inside-p12 -days 30 -out inside.crt
cat certs/refused.crt inside.crt > both.pem
openssl pkcs12 -export -nokeys -jdktrust anyExtendedKeyUsage \
  -in both.pem -passout pass:changeit -out certs/truststore.p12
chmod 644 certs/truststore.p12

docker run --rm --network none -v "$PWD/certs:/app:ro" -v "$PWD:/out" \
  ghcr.io/cdxgen/cdxgen:v13.9.0-arm64 \
  --include-crypto --spec-version 1.7 -o /out/cbom.json /app
jq -r '.components[] | select(.cryptoProperties.assetType == "certificate") | .name' cbom.json
jq -c '.components[] | select(.name == "truststore.p12") | [.properties[] | select(.name == "cdx:crypto:keystoreReadable")]' cbom.json

docker run --rm --network none -e TRUSTINSPECTOR_CMD=/nonexistent \
  -v "$PWD/certs:/app:ro" -v "$PWD:/out" \
  ghcr.io/cdxgen/cdxgen:v13.9.0-arm64 \
  --include-crypto --spec-version 1.7 -o /out/cbom-no-plugin.json /app
jq -r '.components[] | select(.cryptoProperties.assetType == "certificate") | .name' cbom-no-plugin.json
