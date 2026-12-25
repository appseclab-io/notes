#!/bin/sh
# Makes files/: keys, certificates, SSH host keys, an sshd_config and JWKs, each with a known
# role (see FILES in generate.mjs), then copies beside each case the files it reads.
# Names are numbers and every subject is CN=lab: no name says a curve or a role.
# Run it from this folder, with OpenSSL 3 or later, ssh-keygen and Node.js on the PATH:
#   sh make-files.sh
set -eu
rm -rf files && mkdir -p files/sshd
cd files
ec() { openssl genpkey -algorithm EC -pkeyopt "ec_paramgen_curve:$2" -pkeyopt ec_param_enc:named_curve -out "$1.key"; }
ca() { openssl req -new -x509 -key "$1.key" -subj /CN=lab -days 3650 -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -out "$1.crt"; }
# leaf KEY ISSUER KEYUSAGE [EXTENDEDKEYUSAGE]
leaf() {
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,%s\n' "$3" > "$1.ext"
  [ -n "${4:-}" ] && printf 'extendedKeyUsage=%s\n' "$4" >> "$1.ext"
  openssl req -new -key "$1.key" -subj /CN=lab -out "$1.csr"
  openssl x509 -req -in "$1.csr" -CA "$2.crt" -CAkey "$2.key" -days 3650 -extfile "$1.ext" -out "$1.crt"
  rm "$1.csr" "$1.ext"
}
ec f1 prime256v1 && ca f1
ec f2 prime256v1 && leaf f2 f1 digitalSignature serverAuth
ec f3 prime256v1 && leaf f3 f1 keyAgreement
openssl genpkey -algorithm ed25519 -out f4.key && ca f4
# An X25519 key cannot sign its own request: the certificate is made from its public key.
openssl genpkey -algorithm x25519 -out f5.key
openssl pkey -in f5.key -pubout -out f5.pub
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,keyAgreement\n' > f5.ext
openssl x509 -new -subj /CN=lab -force_pubkey f5.pub -CA f4.crt -CAkey f4.key -days 3650 -extfile f5.ext -out f5.crt
rm f5.pub f5.ext
ec f6 secp256k1
openssl req -new -x509 -key f6.key -subj /CN=lab -days 3650 -addext keyUsage=critical,digitalSignature -addext extendedKeyUsage=codeSigning -out f6.crt
ec f7 secp384r1 && ca f7
# Control for f6: the same command with P-256.
ec f10 prime256v1
openssl req -new -x509 -key f10.key -subj /CN=lab -days 3650 -addext keyUsage=critical,digitalSignature -addext extendedKeyUsage=codeSigning -out f10.crt
ssh-keygen -q -t ecdsa -b 256 -N '' -C lab -f f8 && mv f8 f8.key
ssh-keygen -q -t ed25519 -N '' -C lab -f f9 && mv f9 f9.key
cat > sshd/sshd_config <<'EOF'
Port 22
HostKey /etc/ssh/host_key
KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256
HostKeyAlgorithms ssh-ed25519,ecdsa-sha2-nistp256
PubkeyAcceptedAlgorithms ssh-ed25519,ecdsa-sha2-nistp256
EOF
node -e "
const c = require('node:crypto');
const fs = require('node:fs');
const jwk = (key, extra) => JSON.stringify({ ...c.createPublicKey(key).export({ format: 'jwk' }), ...extra }) + '\n';
fs.writeFileSync('f11.jwk.json', jwk(fs.readFileSync('f2.key'), { use: 'sig', alg: 'ES256', kid: 'f11' }));
fs.writeFileSync('f12.jwk.json', jwk(fs.readFileSync('f3.key'), { use: 'enc', alg: 'ECDH-ES', kid: 'f12' }));
fs.writeFileSync('f13.jwk.json', jwk(fs.readFileSync('f5.key'), { use: 'enc', alg: 'ECDH-ES', kid: 'f13' }));
fs.writeFileSync('f14.jwk.json', jwk(fs.readFileSync('f4.key'), { use: 'sig', alg: 'EdDSA', kid: 'f14' }));
"
# What each certificate says of its key's use, for the oracle (the image has no openssl).
for crt in *.crt; do printf '%s %s\n' "$crt" "$(openssl x509 -in "$crt" -noout -ext basicConstraints,keyUsage,extendedKeyUsage 2>/dev/null | grep -v ':$' | tr -s ' \n' ' ')"; done > ../work/usage.txt
cd ..
node -e "
const m = require('./manifest.json');
const fs = require('node:fs');
for (const c of m.cases) for (const f of c.needs) fs.copyFileSync('files/' + f, 'cases/' + c.file.replace(/case\.js$/, f));
"
find files -type f | wc -l
