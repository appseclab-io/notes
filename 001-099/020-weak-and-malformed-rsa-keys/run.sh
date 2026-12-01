#!/bin/sh
# Sixteen RSA public keys (five sound, nine weak, two with no usable private key), each written eight ways
# (DER, and seven ways to bend it) into eight kinds of file: 1,024 files. Shows which keys factor from the public
# key alone, what six readers take from each file (OpenSSL, LibreSSL, pyca/cryptography, Node.js, the Go plugin
# cdxgen hands certificates to, and cdxgen's own JavaScript reader), what badkeys says about each key, and then
# what a CBOM records: with cdxgen 13.9.0, with the source of cdxgen's master on the day of the run, and with
# 13.9.0 when its certificate plugin is not available. Last, what happens when a library uses a key it read
# differently, and who can open what it sealed.
#
# Run it from this folder:
#   BADKEYS=/path/to/venv/bin/badkeys sh run.sh /path/to/cdxgen > results.txt 2>&1
# The path is a checkout of https://github.com/cdxgen/cdxgen at the commit named below as MERGED; without it the
# master is left out. BADKEYS is the badkeys command (pip install badkeys, in a venv); without it badkeys is left
# out. It needs Docker, jq, Python 3 with the package cryptography, OpenSSL 4.1 at /opt/homebrew/bin/openssl,
# LibreSSL at /usr/bin/openssl (macOS), and the lab of note 011 beside this folder. Every container runs with the
# network off, and the scanned folders are mounted read-only. No private key, factor or private exponent is
# written to disk: only public keys and certificates, in grid/ and extra/, which git ignores.
set -u
export PYTHONDONTWRITEBYTECODE=1

IMG=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
MERGED=bf8361d7914ce18865317d9f825077b65e5f7d66
PLUGIN=/opt/cdxgen/node_modules/.pnpm/@cdxgen+cdxgen-plugins-bin-linux-arm64@4.4.0/node_modules/@cdxgen/cdxgen-plugins-bin-linux-arm64/plugins/trustinspector/trustinspector-cdxgen-linux-arm64
KINDS='c1 c2 c3 c4 c5 c6 c7 c8'

HERE=$(pwd)
NOTE011="$HERE/../011-what-is-a-cbom"
CDXGEN=${1:-}
BADKEYS=${BADKEYS:-}
SETS='release noplugin'
if [ -n "$CDXGEN" ] && [ "$(git -C "$CDXGEN" rev-parse HEAD 2>/dev/null)" = "$MERGED" ]; then
  SETS='release merged noplugin'
fi

step() {
  echo
  echo "== $1"
}

# The scanner leaves its working files beside the output. They are not kept.
clean() {
  rm -f "$HERE"/work/js-app.atom "$HERE"/work/*.slices.json
}

# scan <release|merged|noplugin> <folder to scan> <output>
# noplugin is the release with TRUSTINSPECTOR_CMD set to a path that does not exist, so the certificate plugin
# cannot run and cdxgen reads the files with its own JavaScript, as it does where the plugin is not installed.
scan() {
  case "$1" in
    release)
      docker run --rm --network none -v "$2:/app:ro" -v "$HERE/work:/out" "$IMG" \
        --include-crypto --spec-version 1.7 -o "/out/$3" /app > /dev/null 2>&1 ;;
    noplugin)
      docker run --rm --network none -e TRUSTINSPECTOR_CMD=/nonexistent/trustinspector \
        -v "$2:/app:ro" -v "$HERE/work:/out" "$IMG" \
        --include-crypto --spec-version 1.7 -o "/out/$3" /app > "$HERE/work/noplugin.log" 2>&1 ;;
    merged)
      docker run --rm --network none -v "$CDXGEN:/src:ro" -v "$2:/app:ro" -v "$HERE/work:/out" \
        -v "$NOTE011/merged-fix:/merged-fix:ro" --entrypoint sh "$IMG" /merged-fix/run.sh "/out/$3" > "$HERE/work/merged.log" 2>&1
      grep -E 'The image has|Every dependency' "$HERE/work/merged.log" | sort -u > "$HERE/work/merged-deps.txt" ;;
  esac
  clean
}

count() {
  jq -r '"\(input_filename | split("/") | last): \(.components | length) entries"' "$HERE/work/$1"
}

validate() {
  docker run --rm --network none --entrypoint cdx-validate -v "$HERE/work:/out:ro" "$IMG" \
    -i "/out/$1" --no-deep --strict 2>/dev/null | grep -m1 -o -E 'schemaValid=[a-z]+|Schema validation failed'
}

step "Versions"
date -u '+Run on %d %b %Y, %H:%M UTC'
docker image inspect "$IMG" --format 'image {{index .RepoDigests 0}}'
docker run --rm --network none --entrypoint sh "$IMG" -c 'echo "cdxgen $(node -p "require(\"/opt/cdxgen/package.json\").version"), Node.js $(node --version), OpenSSL $(node -p process.versions.openssl)"'
docker run --rm --network none --entrypoint sh "$IMG" -c 'd=$(find /opt/cdxgen/node_modules/.pnpm -maxdepth 1 -name "@cdxgen+cdxgen-plugins-bin-linux-arm64@*" | head -1); s=$(find "$d" -name "sbom-trustinspector-postbuild.cdx.json" | head -1); echo "certificate plugin: trustinspector, from ${d##*/}, built with $(grep -m1 -o -E "go1\.[0-9]+(\.[0-9]+)?" "$s")"'
echo "$(/opt/homebrew/bin/openssl version | cut -d'(' -f1)at /opt/homebrew/bin/openssl; $(/usr/bin/openssl version) at /usr/bin/openssl"
python3 -I -c "import sys, cryptography; from cryptography.hazmat.backends.openssl import backend; print('Python', sys.version.split()[0] + ', cryptography', cryptography.__version__ + ',', backend.openssl_version_text())"
[ -n "$BADKEYS" ] && echo "badkeys $("$BADKEYS" --version 2>&1 | tail -1)"
docker version --format 'Docker {{.Server.Version}}'
jq --version

rm -rf work
step "1. Sixteen public keys, new on every run, each written eight ways into eight files"
echo "\$ python3 make-grid.py"
python3 -I make-grid.py
printf 'the certificate of k01-control, checked against its issuer: '
/opt/homebrew/bin/openssl verify -CAfile work/issuer.crt grid/k01-control/f1-der/c2-certificate.crt | sed 's/.*: //'

step "2. Which keys factor from the public key alone, and the eight forms read back from the bytes"
echo "\$ python3 proofs.py"
python3 -I proofs.py

step "3. What six readers take from each of the 1,024 files"
echo "\$ python3 readers.py   (OpenSSL 4.1, LibreSSL, pyca/cryptography, on this Mac)"
python3 -I readers.py 2>&1 | grep -v -E 'UserWarning|load_der_pkcs7'
echo "\$ node readers-node.mjs   (Node.js and its OpenSSL, inside the image)"
docker run --rm --network none -v "$HERE:/lab:ro" -w /lab --entrypoint node "$IMG" readers-node.mjs > work/readers-node.json
echo "$(jq length work/readers-node.json) files"
echo "\$ trustinspector-cdxgen certs --stdin   (the Go plugin cdxgen gives certificate files to, inside the image, with the same file list a scan gives it)"
(cd grid && find . -type f ! -name manifest.json | sort | sed 's#^\./#/app/#') \
  | docker run --rm -i --network none -v "$HERE/grid:/app:ro" --entrypoint "$PLUGIN" "$IMG" certs --stdin > work/trustinspector.json
echo "$(jq '.materials | length' work/trustinspector.json) materials"
echo "\$ node js-reader.mjs /opt/cdxgen/lib/inventory/certificates.js   (cdxgen's own JavaScript reader, inside the image)"
docker run --rm --network none -v "$HERE:/lab:ro" -w /lab --entrypoint node "$IMG" js-reader.mjs /opt/cdxgen/lib/inventory/certificates.js > work/js-reader.json
echo "$(jq length work/js-reader.json) files"

if [ -n "$BADKEYS" ]; then
  step "4. badkeys on the keys, every check but the blocklist; what it recovers is checked in memory and not written"
  echo "\$ python3 badkeys-run.py \$BADKEYS"
  python3 -I badkeys-run.py "$BADKEYS"
else
  echo
  echo "BADKEYS was not set: badkeys was not run."
fi

step "5. The scans: each kind of file alone (128 files each), then the other 89 files"
for set in $SETS; do
  case "$set" in
    release) echo "with the release, cdxgen 13.9.0:" ;;
    merged) echo "with the master:" ;;
    noplugin) echo "with the release and its certificate plugin not available (TRUSTINSPECTOR_CMD names no file):" ;;
  esac
  for c in $KINDS; do
    scan "$set" "$HERE/work/by-container/$c" "cbom-$set-$c.json"
    count "cbom-$set-$c.json"
  done
  scan "$set" "$HERE/extra" "cbom-extra-$set.json"
  count "cbom-extra-$set.json"
  [ "$set" = merged ] && cat work/merged-deps.txt
  [ "$set" = noplugin ] && echo "lines of the last scan's output that name the plugin: $(grep -c -i trustinspector work/noplugin.log)"
done
case "$SETS" in
  *merged*) git -C "$CDXGEN" log -1 --date=format:'%d %b %Y' --format='master: commit %h of %cd, %s' "$MERGED" ;;
  *) echo "No checkout of cdxgen at commit $MERGED was given: the master was not run." ;;
esac

step "6. What each reader and each CBOM says, file by file"
echo "\$ python3 read-grid.py"
python3 -I read-grid.py

step "7. A key read differently, in use: who can open what a library seals with it"
echo "\$ python3 in-use.py $IMG"
python3 -I in-use.py "$IMG"

step "8. What the scan says about the files it leaves out: the release in debug mode, on the 128 .crt files"
echo "\$ CDXGEN_DEBUG_MODE=debug cdxgen --include-crypto --spec-version 1.7 <the .crt files>"
docker run --rm --network none -e CDXGEN_DEBUG_MODE=debug -v "$HERE/work/by-container/c2:/app:ro" -v "$HERE/work:/out" "$IMG" \
  --include-crypto --spec-version 1.7 -o /out/debug.json /app > work/debug.log 2>&1
clean
python3 -I read-grid.py --debug-log work/debug.log

step "9. Schema check of the CBOMs"
rm -rf cboms
mkdir cboms
total=0
valid=0
for set in $SETS; do
  for c in $KINDS extra; do
    f="cbom-$set-$c.json"
    [ "$c" = extra ] && f="cbom-extra-$set.json"
    total=$((total + 1))
    [ "$(validate "$f")" = "schemaValid=true" ] && valid=$((valid + 1)) || echo "$f: NOT VALID"
    cp "work/$f" cboms/
  done
done
echo "schemaValid=true for $valid of $total files"
