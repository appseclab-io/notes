#!/bin/sh
# The seven cases of issue 4929 (a-g), and cases with entries no parser reads (u1-u6), plus an RSA-PSS key (p1).
# Run from upstream/cdxgen of the lab copy. No private key is written: every key goes to /dev/null.
set -u
OPENSSL=/opt/homebrew/bin/openssl
WORK="$(pwd)/work-retest"
LAB="$(cd ../.. && pwd)"
rm -rf "$WORK" && mkdir -p "$WORK/cases" "$WORK/tmp"
certificate() {
  out=$1; cn=$2; shift 2
  mkdir -p "$(dirname "$WORK/$out")"
  "$OPENSSL" req -x509 -newkey rsa:2048 -nodes -keyout /dev/null "$@" -subj "/CN=$cn" -days 30 -out "$WORK/$out" 2>/dev/null
}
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

# u: entries no parser reads, each beside a good certificate where the file holds more than one
certificate tmp/u-good.crt u-good
"$OPENSSL" x509 -in "$WORK/tmp/u-good.crt" -outform DER -out "$WORK/tmp/u-good.der"
python3 -I - "$WORK" "$LAB" <<'PY'
import base64, os, pathlib, sys
work, lab = pathlib.Path(sys.argv[1]), sys.argv[2]
sys.path.insert(0, lab)
import der
good = (work / "tmp/u-good.der").read_bytes()
good_pem = (work / "tmp/u-good.crt").read_text()
junk = bytes(range(7, 250, 3)) * 3                       # base64 that decodes to bytes that are not DER
truncated = good[: len(good) // 2]                        # a certificate cut in half
not_a_cert = der.seq(der.integer(0))                      # well-formed DER, not a certificate
def write(rel, data):
    p = work / "cases" / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data if isinstance(data, bytes) else data.encode())
write("u1-pem-junk/junk.crt", der.pem("CERTIFICATE", junk))
write("u2-der-truncated/truncated.der", truncated)
write("u3-chain-junk/chain.pem", good_pem + der.pem("CERTIFICATE", junk))
write("u4-p7b-not-a-cert/bundle.p7b", der.pkcs7_bundle(good, not_a_cert))
write("u5-p12-truncated/truststore.p12", der.pkcs12_truststore([truncated, good]))
write("u6-pubkey-junk/junk.pub", der.pem("PUBLIC KEY", junk))
PY
# p1: an RSA-PSS key, as openssl writes it when asked for one
certificate cases/p1-rsa-pss/pss.crt p1-rsa-pss -newkey rsa-pss -pkeyopt rsa_keygen_bits:2048
chmod -R a+rX "$WORK/cases"
"$OPENSSL" x509 -in "$WORK/cases/p1-rsa-pss/pss.crt" -noout -text | grep -E 'Public Key Algorithm|Public-Key' | sed 's/^ */p1: /'
for f in u4-p7b-not-a-cert/bundle.p7b; do "$OPENSSL" pkcs7 -inform DER -in "$WORK/cases/$f" -print_certs -noout 2>&1 | head -2 | sed "s#^#$f: #"; done
"$OPENSSL" pkcs12 -in "$WORK/cases/u5-p12-truncated/truststore.p12" -passin pass:changeit -nokeys -info 2>&1 | grep -E 'Certificate bag|MAC|error' | head -4 | sed 's/^/u5: /'
ls "$WORK/cases"
