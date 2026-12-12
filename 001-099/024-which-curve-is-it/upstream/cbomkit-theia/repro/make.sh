#!/bin/sh
# Makes one public key and one self-signed certificate per curve, neutral names, no private key kept.
set -eu
rm -rf files && mkdir files && tmp=$(mktemp -d)
i=0
for alg in EC:prime256v1 EC:secp384r1 EC:secp256k1 x25519 ed25519 ed448; do
  i=$((i + 1))
  case $alg in
    EC:*) openssl genpkey -algorithm EC -pkeyopt "ec_paramgen_curve:${alg#EC:}" -pkeyopt ec_param_enc:named_curve -out "$tmp/k" ;;
    *) openssl genpkey -algorithm "$alg" -out "$tmp/k" ;;
  esac
  openssl pkey -in "$tmp/k" -pubout -out "files/k$i.pub"
  [ "$alg" = x25519 ] || openssl req -new -x509 -key "$tmp/k" -subj /CN=lab -days 3650 -out "files/k$i.crt"
done
rm -rf "$tmp"
echo "k1 P-256, k2 P-384, k3 secp256k1, k4 X25519, k5 Ed25519, k6 Ed448" > files/README.txt
