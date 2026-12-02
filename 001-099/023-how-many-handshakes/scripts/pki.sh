#!/bin/sh
# A throwaway CA and one server certificate (P-256, lab.test and 127.0.0.1),
# made fresh in the container for every run. Nothing here is committed.
set -eu
d=${1:-/lab/pki}
mkdir -p "$d"
cd "$d"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ca.key 2>/dev/null
openssl req -x509 -new -key ca.key -subj "/CN=Lab 023 CA" -days 2 -out ca.crt \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out server.key 2>/dev/null
openssl req -new -key server.key -subj "/CN=lab.test" -out server.csr
printf 'subjectAltName=DNS:lab.test,IP:127.0.0.1\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n' > ext.cnf
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -extfile ext.cnf -out server.crt 2>/dev/null
rm -f server.csr ext.cnf ca.srl
# NSS tools want a database
if command -v certutil >/dev/null; then
  mkdir -p nss && certutil -N -d sql:nss --empty-password
  openssl pkcs12 -export -in server.crt -inkey server.key -name server -passout pass: -out server.p12
  pk12util -i server.p12 -d sql:nss -W '' >/dev/null
  certutil -A -d sql:nss -n ca -t CT,, -i ca.crt
fi
echo "pki ready in $d"
