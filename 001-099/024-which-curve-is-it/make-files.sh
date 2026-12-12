#!/bin/sh
# Makes files/: for each of the eight curves a private key (PEM), its public key (PEM)
# and its public key as a JWK; for the six that sign, a self-signed certificate.
# Then copies, beside each case of cases/unnamed/, the file that case reads.
# Run it from this folder, with OpenSSL 3 or later and Node.js on the PATH (the cdxgen image has no openssl):
#   sh make-files.sh
set -eu
rm -rf files && mkdir files
# The files are named by number (f1 to f8, in the order of FILE_CURVES in generate.mjs) and the
# certificates' subject is the same for all: no name says which curve a file holds.
ec() { openssl genpkey -algorithm EC -pkeyopt "ec_paramgen_curve:$2" -pkeyopt ec_param_enc:named_curve -out "files/$1.key"; }
ec f1 prime256v1
ec f2 secp384r1
ec f3 secp521r1
ec f4 secp256k1
openssl genpkey -algorithm x25519 -out files/f5.key
openssl genpkey -algorithm x448 -out files/f6.key
openssl genpkey -algorithm ed25519 -out files/f7.key
openssl genpkey -algorithm ed448 -out files/f8.key
for key in files/*.key; do
  base=${key%.key}
  openssl pkey -in "$key" -pubout -out "$base.pub"
  case $base in
    files/f5|files/f6) ;;
    *) openssl req -new -x509 -key "$key" -subj "/CN=lab" -days 3650 -out "$base.crt" ;;
  esac
  node -e "const c=require('node:crypto');const fs=require('node:fs');process.stdout.write(JSON.stringify(c.createPublicKey(fs.readFileSync('$base.pub')).export({format:'jwk'}))+'\\n')" > "$base.jwk.json"
done
node -e "
const m = require('./manifest.json');
const fs = require('node:fs');
for (const c of m.cases) for (const f of c.needs ?? []) fs.copyFileSync('files/' + f, 'cases/' + c.file.replace(/case\.js$/, f));
"
ls files | wc -l
