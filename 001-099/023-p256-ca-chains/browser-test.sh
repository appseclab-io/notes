#!/usr/bin/env bash
# Does Chrome's RejectNonLeafEcdsaP256ForKnownRoots flag reject a chain with a
# P-256 CA, and does it spare a P-256 root installed locally?
#
# Needs a Chrome built between main positions 1762153 (the flag added,
# disabled by default) and 1770138 (the flag enabled by default and
# date-gated to 2027-03-15 00:00 UTC, so a later build rejects nothing
# before that date and "flag off" no longer means off). Measured with
# Canary 161.0.8213.0 (position 1768358). Needs OpenSSL too. Usage:
#   CHROME="/path/to/Google Chrome Canary" ./browser-test.sh make     # writes work/browser/
#   (install work/browser/root.pem as a trusted root yourself, see below)
#   CHROME="/path/to/Google Chrome Canary" ./browser-test.sh run      # writes browser-results.txt
#   ./browser-test.sh chains   # the public sites' chains, key per certificate, into browser-chains.txt
#   (remove the root, see below)
#
# On macOS, install and remove the root with (each asks for your password):
#   security add-trusted-cert -r trustRoot -p ssl -k ~/Library/Keychains/login.keychain-db work/browser/root.pem
#   security remove-trusted-cert work/browser/root.pem
#   security delete-certificate -c "AppSecLab 023 test root P-256" ~/Library/Keychains/login.keychain-db
set -euo pipefail
cd "$(dirname "$0")"
W=work/browser
FLAG=RejectNonLeafEcdsaP256ForKnownRoots
PUBLIC=(www.google.com github.com www.wikipedia.org)
PORT=8443

make_chain() {
  mkdir -p "$W" && cd "$W"
  cat > ext.cnf <<'CNF'
[ca]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
[leaf]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
CNF
  for n in root int leaf; do openssl ecparam -name prime256v1 -genkey -noout -out $n.key; done
  openssl req -x509 -new -key root.key -subj "/CN=AppSecLab 023 test root P-256" \
    -days 30 -sha256 -addext basicConstraints=critical,CA:TRUE \
    -addext keyUsage=critical,keyCertSign,cRLSign -out root.pem
  openssl req -new -key int.key -subj "/CN=AppSecLab 023 test intermediate P-256" -out int.csr
  openssl x509 -req -in int.csr -CA root.pem -CAkey root.key -CAcreateserial -days 30 \
    -sha256 -extfile ext.cnf -extensions ca -out int.pem
  openssl req -new -key leaf.key -subj "/CN=localhost" -out leaf.csr
  openssl x509 -req -in leaf.csr -CA int.pem -CAkey int.key -CAcreateserial -days 30 \
    -sha256 -extfile ext.cnf -extensions leaf -out leaf.pem
  openssl verify -CAfile root.pem -untrusted int.pem leaf.pem
}

visit() {  # label url [flag]: two retries when the browser hung and logged nothing
  once "$@" > "$W/visit.txt" || once "$@" > "$W/visit.txt" ||
    once "$@" > "$W/visit.txt" || true
  cat "$W/visit.txt"
}

once() {
  local prof="$W/prof" log="$W/netlog.json"
  pkill -f -- "--user-data-dir=$prof" 2>/dev/null || true
  rm -rf "$prof" "$log"
  timeout 60 "$CHROME" --headless=new --user-data-dir="$prof" --no-first-run \
    --disable-quic ${3:+--enable-features=$3} --log-net-log="$log" \
    --virtual-time-budget=5000 --dump-dom "$2" > /dev/null 2>&1 || true
  pkill -f -- "--user-data-dir=$prof" 2>/dev/null || true
  python3 -I read-netlog.py "$1" "$log" "$(python3 -c 'import sys,urllib.parse;print(urllib.parse.urlsplit(sys.argv[1]).hostname)' "$2")"
}

run() {
  : "${CHROME:?set CHROME to a Chrome binary that has the flag}"
  openssl s_server -accept $PORT -cert $W/leaf.pem -key $W/leaf.key \
    -cert_chain $W/int.pem -www > $W/server.log 2>&1 &
  SERVER=$!
  trap 'kill $SERVER 2>/dev/null || true' EXIT
  python3 -c 'import time; time.sleep(2)'
  # The first headless start on a new machine can hang past the timeout:
  # one throwaway visit warms it up.
  visit warmup "https://www.wikipedia.org/" > /dev/null || true
  {
    echo "# $("$CHROME" --version)"
    for mode in off on; do
      f=""; [ $mode = on ] && f=$FLAG
      for h in "${PUBLIC[@]}"; do visit "flag-$mode" "https://$h/" $f; done
      visit "flag-$mode" "https://127.0.0.1:$PORT/" $f
    done
  } | tee browser-results.txt
}

chains() {  # what each public site serves, read apart from the browser
  for h in "${PUBLIC[@]}"; do
    echo "# $h, $(date -u +%Y-%m-%dT%H:%MZ)"
    echo | openssl s_client -connect "$h:443" -servername "$h" -showcerts 2>/dev/null |
      python3 -I -c '
import re, subprocess, sys
pems = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", sys.stdin.read(), re.S)
for i, pem in enumerate(pems):
    out = subprocess.run(["openssl", "x509", "-noout", "-subject", "-text"], input=pem,
                         capture_output=True, text=True).stdout
    key = re.search(r"ASN1 OID: (\S+)|Public-Key: \((\d+ bit)\)", out)
    print(i, out.splitlines()[0].removeprefix("subject="), "|", key.group(1) or key.group(2))
'
  done | tee browser-chains.txt
}

case "${1:-}" in
  make) make_chain ;;
  run) run ;;
  chains) chains ;;
  *) echo "usage: $0 make|run|chains" >&2; exit 2 ;;
esac
