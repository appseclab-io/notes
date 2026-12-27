#!/bin/sh
# Makes, with OpenSSL 3.5 or later, the public key and a self-signed certificate of
# each of the 12 SLH-DSA sets in files/. The private keys live in a temporary folder
# that is removed. Then make-files.mjs, in the Node.js of the cdxgen image, adds the
# pre-hash certificates and writes manifest-files.json.
#   OPENSSL=/opt/homebrew/bin/openssl sh make-files.sh
set -u
OPENSSL=${OPENSSL:-openssl}
HERE=$(pwd)
"$OPENSSL" version
rm -rf files && mkdir files
SECRET=$(mktemp -d) && trap 'rm -rf "$SECRET"' EXIT
for hash in SHA2 SHAKE; do for level in 128 192 256; do for profile in s f; do
  std="SLH-DSA-$hash-$level$profile"
  set="slh-dsa-$(echo $hash | tr A-Z a-z)-$level$profile"
  "$OPENSSL" genpkey -algorithm "$std" -out "$SECRET/k.pem" &&
  "$OPENSSL" pkey -in "$SECRET/k.pem" -pubout -out "files/$set.pub.pem" &&
  "$OPENSSL" req -new -x509 -key "$SECRET/k.pem" -subj "/CN=release signing $set" -days 365 -out "files/$set.crt" || exit 1
  rm -f "$SECRET/k.pem"
done; done; done
docker run --rm --network none -v "$HERE:/lab" -w /lab --entrypoint node ghcr.io/cdxgen/cdxgen:v13.9.0-arm64 make-files.mjs
