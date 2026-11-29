#!/bin/sh
# Runs every call of encryption/ and signature/ once, to show what it does. Then
# scans the two folders with cdxgen 13.9.0 and with the cdxgen source at the commit
# named below as SOURCE (the merge of pull request 4922, in no release on the day
# of the run), and prints what each file gets. Every container runs with the
# network off, and the scanned folders are mounted read-only.
#
# Run it from this folder: sh run.sh /path/to/cdxgen > results.txt 2>&1
# The path is a checkout of https://github.com/cdxgen/cdxgen at SOURCE. It needs
# Docker, jq and git, and the lab of note 011 beside the lab of note 017: the
# source runs inside the image by that lab's merged-fix/run.sh.
set -u

IMG=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
SOURCE=da62d8ccc6765a4a9ba16ed25313689506b00397
HERE=$(pwd)
NOTE011="$HERE/../../../011-what-is-a-cbom"
CDXGEN=${1:-}
TAB=$(printf '\t')

if [ -z "$CDXGEN" ] || [ "$(git -C "$CDXGEN" rev-parse HEAD 2>/dev/null)" != "$SOURCE" ]; then
  echo "usage: sh run.sh /path/to/cdxgen   (a checkout of cdxgen at commit $SOURCE)"
  exit 1
fi

step() {
  echo
  echo "== $1"
}

# The scanner leaves its working files beside the output. They are not kept.
clean() {
  rm -f "$HERE"/js-app.atom "$HERE"/js-callsites.slices.json "$HERE"/js-reachables.slices.json "$HERE"/js-usages.slices.json
}

# release <folder>: the scan with the image as it is
release() {
  echo "\$ cdxgen --include-crypto --spec-version 1.7 -o cbom-$1-release.json $1   (cdxgen 13.9.0)"
  docker run --rm --network none -v "$HERE/$1:/app:ro" -v "$HERE:/out" "$IMG" \
    --include-crypto --spec-version 1.7 -o "/out/cbom-$1-release.json" /app 2>&1 | grep -E 'created successfully'
  clean
}

# merged <folder>: the same flags with the source at SOURCE, inside the same image
merged() {
  echo "\$ node bin/cdxgen.js --include-crypto --spec-version 1.7 -o cbom-$1-merged.json $1   (the source at $(printf '%.7s' "$SOURCE"))"
  docker run --rm --network none -v "$CDXGEN:/src:ro" -v "$HERE/$1:/app:ro" -v "$HERE:/out" \
    -v "$NOTE011/merged-fix:/merged-fix:ro" --entrypoint sh "$IMG" \
    /merged-fix/run.sh "/out/cbom-$1-merged.json" 2>&1 | grep -E 'The image has|dependencies:|Every dependency|Not running|created successfully'
  clean
}

# entries <cbom> <file>: what the entries that point to a file say, in one line
entries() {
  found=$(jq -r --arg file "$2" '
    [.components[]
      | select(.type == "cryptographic-asset" and any(.properties[]?; .name == "cdx:crypto:sourceLocation" and (.value | startswith($file + ":"))))
      | if .cryptoProperties.assetType == "algorithm" then
          "\(.name) [\(.cryptoProperties.algorithmProperties.primitive // "no primitive")\((.cryptoProperties.algorithmProperties.cryptoFunctions // []) | if length > 0 then ": " + join(", ") else "" end)]"
        else
          "\(.cryptoProperties.relatedCryptoMaterialProperties.type)"
        end]
    | join("; ")' "$1")
  echo "${found:-nothing}"
}

# table <folder>: one row per file, the release beside the source
table() {
  {
    printf 'file\tcdxgen 13.9.0\tthe source at %.7s\n' "$SOURCE"
    for file in "$HERE/$1"/*.js; do
      name=$(basename "$file")
      printf '%s\t%s\t%s\n' "$name" "$(entries "cbom-$1-release.json" "$name")" "$(entries "cbom-$1-merged.json" "$name")"
    done
  } | column -t -s "$TAB"
}

# detail <cbom>: every place in the code an entry points to, with what the entry says
detail() {
  {
    printf 'place in the code\tentry\tits primitive\tits cryptoFunctions\tits cdx:crypto:sourceType\n'
    jq -r '.components[]
      | select(.type == "cryptographic-asset" and .cryptoProperties.assetType == "algorithm") | . as $c
      | .properties[] | select(.name == "cdx:crypto:sourceLocation")
      | [.value, $c.name, ($c.cryptoProperties.algorithmProperties.primitive // "none"),
         (($c.cryptoProperties.algorithmProperties.cryptoFunctions // []) | if length > 0 then join(", ") else "none" end),
         ([$c.properties[] | select(.name == "cdx:crypto:sourceType") | .value | sub("^js-ast:"; "")] | join(", "))]
      | @tsv' "$1" | sort
  } | column -t -s "$TAB"
}

# keys <cbom>: the key entries and what each one links to
keys() {
  {
    printf 'key entry\tsize\tlinks to\n'
    jq -r '.components[]
      | select(.type == "cryptographic-asset" and .cryptoProperties.assetType == "related-crypto-material")
      | .cryptoProperties.relatedCryptoMaterialProperties as $k
      | [.name, ($k.size // "none" | tostring),
         ([$k.relatedCryptographicAssets[]? | select(.type == "algorithm") | .ref | split("/") | last | split("@") | first] | join(", "))]
      | @tsv' "$1" | sort
  } | column -t -s "$TAB"
}

validate() {
  printf '%s: ' "$1"
  docker run --rm --network none --entrypoint cdx-validate -v "$HERE:/out:ro" "$IMG" \
    -i "/out/$1" --no-deep --strict 2>/dev/null | grep -m1 -o -E 'schemaValid=[a-z]+|Schema validation failed'
}

step "Versions"
date -u '+Run on %d %b %Y, %H:%M UTC'
docker image inspect "$IMG" --format 'image {{index .RepoDigests 0}}'
docker run --rm --network none --entrypoint sh "$IMG" -c 'echo "cdxgen $(node -p "require(\"/opt/cdxgen/package.json\").version"), Node.js $(node --version), OpenSSL $(node -p process.versions.openssl)"'
git -C "$CDXGEN" log -1 --date=format:'%d %b %Y' --format='cdxgen source: commit %h of %cd, %s' "$SOURCE"

step "1. What each call does, run once and checked with code of our own"
echo "\$ node check-calls.js"
docker run --rm --network none -v "$HERE:/lab:ro" -w /lab --entrypoint node "$IMG" check-calls.js

step "2. The scans"
for folder in encryption signature; do
  release "$folder"
  merged "$folder"
done

step "3. encryption/: what each file gets"
table encryption

step "4. signature/: what each file gets"
table signature

step "5. encryption/ with the source at $(printf '%.7s' "$SOURCE"): every algorithm entry, by place in the code"
detail cbom-encryption-merged.json
echo
keys cbom-encryption-merged.json

step "6. signature/ with the source at $(printf '%.7s' "$SOURCE"): every algorithm entry, by place in the code"
detail cbom-signature-merged.json
echo
keys cbom-signature-merged.json

step "7. Schema check of the four files"
for file in cbom-encryption-release.json cbom-encryption-merged.json cbom-signature-release.json cbom-signature-merged.json; do
  validate "$file"
done
