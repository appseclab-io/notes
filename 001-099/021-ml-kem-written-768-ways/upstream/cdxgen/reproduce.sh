#!/bin/sh
# The reproduction printed in the report, as printed. It needs OpenSSL 3.5 or later (for ML-DSA), Docker and jq,
# and writes no private key. Run it in an empty folder.
mkdir code both
printf "const crypto = require('node:crypto');\n\ncrypto.generateKeyPairSync('ml-dsa-65');\n" > code/keys.js
cp code/keys.js both/
openssl req -x509 -newkey ml-dsa-65 -nodes -keyout /dev/null \
  -subj /CN=ml-dsa-65 -days 30 -out both/ml-dsa-65.crt

for folder in code both; do
  docker run --rm --network none -v "$PWD/$folder:/app:ro" -v "$PWD:/out" \
    ghcr.io/cdxgen/cdxgen:v13.9.0-arm64 \
    --include-crypto --spec-version 1.7 -o "/out/$folder.json" /app > /dev/null
  jq -c '.components[] | select(.cryptoProperties.assetType == "algorithm") | {name, algorithmProperties: .cryptoProperties.algorithmProperties}' "$folder.json"
done
