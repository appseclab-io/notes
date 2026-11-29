#!/bin/sh
# Runs 31 uses of RSA in Node.js, scans them with cdxgen 13.9.0 and with the source
# of the fix merged two days after that release, reads each CBOM case by case, and
# gives both to the three compliance checks of CBOMkit.
#
# Run it from this folder, after `npm ci --ignore-scripts` in uses/:
#   sh run.sh /path/to/cbomkit /path/to/cdxgen > results.txt 2>&1
# The first path is a clone of https://github.com/cbomkit/cbomkit. Without it the
# script stops after the scans. The second is a checkout of
# https://github.com/cdxgen/cdxgen at the commit named below as MERGED. Without it
# the merged fix is left out. It needs Docker, jq and git, and the labs of notes 011
# and 016 beside this folder. Every container runs with the network off, except the
# backend of CBOMkit, its database and its policy server, which share a Docker
# network with no route out and no published port.
set -u

IMG=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
MERGED=da62d8ccc6765a4a9ba16ed25313689506b00397
OPA=openpolicyagent/opa@sha256:c3e940a236811f34a9bdf1b98e1a441db7f1ef81151a0bb4a9706467a11c8cd9
BACKEND=ghcr.io/cbomkit/cbomkit@sha256:20d37926b979d7c901d130fe8a4178c3f87601df4a69e66e366710f767f6b007
DATABASE=postgres@sha256:aa6cb33cf4c19c765cefcf48d96176258800870a9a1e930ad126200f9d825139
RELEASE=feace38c0e9b4ea196d8d026bf20476ed0a80a08
MAIN=b1bef1453676a91f99f1f493793515d5bd51953b

HERE=$(pwd)
NOTE011="$HERE/../011-what-is-a-cbom"
NOTE016="$HERE/../016-what-a-policy-reads-in-a-cbom"
CBOMKIT=${1:-}
CDXGEN=${2:-}
WORK="$HERE/work"
URL='http://localhost:8081/api/v1/compliance/check?policyIdentifier=quantum_safe'
FILES='as-written crypto-only algorithms-only'
SETS=released

if [ ! -d "$HERE/uses/node_modules/node-forge" ]; then
  echo "run \`npm ci --ignore-scripts\` in uses/ first: three cases call a library"
  exit 1
fi

step() {
  echo
  echo "== $1"
}

# Our scripts run inside the scanner's image, on its Node.js, with the network off.
ours() {
  echo "\$ node $*"
  docker run --rm --network none -v "$HERE:/lab:ro" -w /lab --entrypoint node "$IMG" "$@"
}

# The scanner leaves its working files beside the output. They are not kept.
clean() {
  rm -f "$HERE"/js-app.atom "$HERE"/js-callsites.slices.json "$HERE"/js-reachables.slices.json "$HERE"/js-usages.slices.json
}

# scan <output> <how the folder is mounted, in words> [more arguments of docker run]
# The folder is mounted read-only. An empty volume over a subfolder hides it.
scan() {
  output=$1
  echo "\$ cdxgen --include-crypto --spec-version 1.7 -o $output uses   ($2)"
  shift 2
  docker run --rm --network none -v "$HERE/uses:/app:ro" "$@" -v "$HERE:/out" "$IMG" \
    --include-crypto --spec-version 1.7 -o "/out/$output" /app 2>&1 | tee "$WORK/scan-$output.log" | grep -E 'cryptographic-asset|created successfully'
  clean
}

# merged <folder to scan> <folder for the output> <output> [more arguments of docker run]
# The source of the merged fix, run inside the same image with the dependencies the
# image has, by the script of note 011's lab (merged-fix/run.sh). Same flags as scan.
merged() {
  scanned=$1
  folder=$2
  output=$3
  shift 3
  docker run --rm --network none -v "$CDXGEN:/src:ro" -v "$scanned:/app:ro" \
    -v "$folder:/out" -v "$NOTE011/merged-fix:/merged-fix:ro" "$@" --entrypoint sh "$IMG" \
    /merged-fix/run.sh "/out/$output" 2>&1
}

# entries <cbom> <file>: the cryptographic entries that point to a file of variants/
entries() {
  found=$(jq -r --arg file "$2" '[.components[] | select(.type == "cryptographic-asset" and any(.properties[]?; .name == "cdx:crypto:sourceLocation" and (.value | startswith($file + ":")))) | "\(.name) [\(.cryptoProperties.algorithmProperties.primitive // "no primitive")]"] | join("; ")' "$1")
  echo "${found:-nothing}"
}

counts() {
  jq -r '"\(input_filename | split("/") | last): \([.components[] | .type] | group_by(.) | map("\(.[0]) \(length)") | join(", ")); cryptographic entries by asset type: \([.components[] | select(.type == "cryptographic-asset") | .cryptoProperties.assetType] | group_by(.) | map("\(.[0]) \(length)") | join(", "))"' "$1"
}

# The algorithm entries with the places in the code, without what changes on every run
algorithms() {
  jq -S '[.components[] | select(.type == "cryptographic-asset" and .cryptoProperties.assetType == "algorithm" and any(.properties[]?; .name == "cdx:crypto:sourceLocation")) | {name, cryptoProperties, at: [.properties[] | select(.name == "cdx:crypto:sourceLocation") | .value]}]' "$1"
}

validate() {
  printf '%s: ' "$1"
  docker run --rm --network none --entrypoint cdx-validate -v "$HERE:/out:ro" "$IMG" \
    -i "/out/$1" --no-deep --strict 2>/dev/null | grep -m1 -o -E 'schemaValid=[a-z]+|Schema validation failed'
}

# opa <release|main> <arguments of opa>
opa() {
  policy="$1"
  shift
  docker run --rm --network none -v "$WORK/policy-$policy:/w:ro" -v "$WORK/in:/in:ro" -w /w "$OPA" "$@"
}

# The backend with the settings of the prod profile of the project's docker-compose.yaml.
start_backend() {
  docker run -d --name lab017-backend --network lab017 \
    -e CBOMKIT_DB_TYPE=postgresql -e CBOMKIT_DB_JDBC_URL=jdbc:postgresql://db:5432/postgres \
    -e CBOMKIT_PORT=8081 -e CBOMKIT_DB_USERNAME=cbomkit -e CBOMKIT_DB_PASSWORD=cbomkit \
    -e CBOMKIT_FRONTEND_URL_CORS=http://localhost:8001 -e CBOMKIT_OPA_API_BASE=http://opa:8181 \
    -v "$WORK/in:/in:ro" "$BACKEND" > /dev/null
  tries=0
  until docker logs lab017-backend 2>&1 | grep -q 'Listening on' || [ "$tries" -ge 120 ]; do
    tries=$((tries + 1))
    sleep 1
  done
  docker logs lab017-backend 2>&1 | grep -E 'compliance service' | sed -E 's/^[0-9-]+ [0-9:,]+ / /'
}

# ask <folder of the answers>: the request the frontend makes, once per file
ask() {
  echo "\$ curl -H 'Content-Type: application/json' --data-binary @<file> '$URL'   (once per file, from inside the backend's container)"
  for set in $SETS; do
    mkdir -p "$WORK/answers/$1/$set"
    for file in $FILES; do
      answer="$WORK/answers/$1/$set/$file"
      docker exec lab017-backend curl -sS -o - -w '\n%{http_code}\n' -H 'Content-Type: application/json' \
        --data-binary "@/in/$set/$file.json" "$URL" > "$answer.raw" 2> /dev/null
      tail -n 1 "$answer.raw" > "$answer.status"
      sed '$d' "$answer.raw" > "$answer.json"
      rm -f "$answer.raw"
      echo "$set/$file.json: HTTP $(cat "$answer.status")"
    done
  done
}

cleanup() {
  docker rm -f -v lab017-backend lab017-opa lab017-database > /dev/null 2>&1
  docker network rm lab017 > /dev/null 2>&1
}
trap cleanup EXIT
cleanup

rm -rf "$WORK"
mkdir -p "$WORK/in" "$WORK/answers" "$WORK/policy-release" "$WORK/policy-main"

step "Versions"
date -u '+Run on %d %b %Y, %H:%M UTC'
docker image inspect "$IMG" --format 'image {{index .RepoDigests 0}}'
docker run --rm --network none --entrypoint sh "$IMG" -c 'echo "cdxgen $(node -p "require(\"/opt/cdxgen/package.json\").version"), Node.js $(node --version), OpenSSL $(node -p process.versions.openssl)"'
jq -r '"libraries of uses/: " + ([.packages | to_entries[] | select(.key | test("^node_modules/(jose|jsonwebtoken|node-forge)$")) | "\(.key | split("/") | last) \(.value.version)"] | join(", "))' "$HERE/uses/package-lock.json"
docker version --format 'Docker {{.Server.Version}}'
jq --version

step "1. Keys and a certificate for the cases, new on every run"
echo "\$ node make-fixtures.js"
docker run --rm --network none -v "$HERE:/lab" -w /lab --entrypoint node "$IMG" make-fixtures.js

step "2. The 31 cases, each run once and checked with code of our own"
ours run-uses.js

step "3. The scan with the release, cdxgen 13.9.0"
scan cbom-uses.json "the folder as a repository has it: dependencies not installed" -v /app/node_modules
counts cbom-uses.json

step "4. What the CBOM of the release says, case by case"
ours read-cbom.mjs cases.json cbom-uses.json

step "5. What the release says it left out"
echo "\$ CDXGEN_DEBUG_MODE=debug cdxgen --include-crypto --spec-version 1.7 uses   (the scan of step 3, in debug mode)"
docker run --rm --network none -e CDXGEN_DEBUG_MODE=debug -v "$HERE/uses:/app:ro" -v /app/node_modules -v "$WORK:/out" "$IMG" \
  --include-crypto --spec-version 1.7 -o /out/debug.json /app > "$WORK/debug.log" 2>&1
grep -E 'Skipped [0-9]+ detected algorithm' "$WORK/debug.log" || echo "no line about skipped names"
echo "lines about skipped names in the output of step 3, without debug mode: $(grep -c -E 'Skipped [0-9]+ detected algorithm' "$WORK/scan-cbom-uses.json.log")"

step "6. The release with the dependencies installed"
scan cbom-uses-with-modules.json "node_modules present"
counts cbom-uses-with-modules.json
algorithms cbom-uses.json > "$WORK/a.json"
algorithms cbom-uses-with-modules.json > "$WORK/b.json"
if cmp -s "$WORK/a.json" "$WORK/b.json"; then
  echo "algorithm entries and their places in the code: the same as in step 3"
else
  echo "algorithm entries and their places in the code: DIFFERENT from step 3"
  diff "$WORK/a.json" "$WORK/b.json"
fi
rm -f "$HERE/cbom-uses-with-modules.json"

step "7. The release without the keys and the certificate, as when they are kept out of the repository"
scan cbom-uses-no-keys.json "uses/fixtures hidden" -v /app/node_modules -v /app/fixtures
counts cbom-uses-no-keys.json
algorithms cbom-uses-no-keys.json > "$WORK/b.json"
cmp -s "$WORK/a.json" "$WORK/b.json" && echo "algorithm entries and their places in the code: the same as in step 3"
jq -r '"entries that say RSA in a name: " + ([.components[] | select(.type == "cryptographic-asset" and (.name | test("rsa"; "i"))) | .name] | join(", "))' cbom-uses-no-keys.json

step "8. The release with a project type: -t js"
echo "\$ cdxgen -t js --include-crypto --spec-version 1.7 uses"
docker run --rm --network none -v "$HERE/uses:/app:ro" -v /app/node_modules -v "$WORK:/out" "$IMG" \
  -t js --include-crypto --spec-version 1.7 -o /out/t-js.json /app > /dev/null 2>&1
counts "$WORK/t-js.json"

if [ -n "$CDXGEN" ] && [ "$(git -C "$CDXGEN" rev-parse HEAD 2>/dev/null)" = "$MERGED" ]; then
  SETS='released merged'
  step "9. The fix merged after the release: the source of pull request 4922, run before any release has it"
  git -C "$CDXGEN" log -1 --date=format:'%d %b %Y' --format='cdxgen source: commit %h of %cd, %s' "$MERGED"
  echo "\$ node bin/cdxgen.js --include-crypto --spec-version 1.7 -o cbom-uses-merged.json uses   (that source, inside the image of 13.9.0, with its dependencies)"
  merged "$HERE/uses" "$HERE" cbom-uses-merged.json -v /app/node_modules | grep -E 'The image has|dependencies:|Every dependency|Not running|cryptographic-asset|created successfully'
  clean
  counts cbom-uses-merged.json

  step "10. What the CBOM of the merged fix says, case by case"
  ours read-cbom.mjs cases.json cbom-uses-merged.json

  step "11. What the merged fix says it left out, and what -t js gives"
  merged "$HERE/uses" "$WORK" merged-debug.json -v /app/node_modules -e CDXGEN_DEBUG_MODE=debug > "$WORK/merged-debug.log"
  grep -E 'Skipped [0-9]+ detected algorithm' "$WORK/merged-debug.log" || echo "debug mode: no line about skipped names"
  echo "\$ node bin/cdxgen.js -t js --include-crypto --spec-version 1.7 uses"
  docker run --rm --network none -v "$CDXGEN:/src:ro" -v "$HERE/uses:/app:ro" -v /app/node_modules -v "$WORK:/out" \
    --entrypoint sh "$IMG" -c 'mkdir -p /tmp/cdx && cp -R /src/bin /src/lib /src/data /src/package.json /tmp/cdx/ && ln -s /opt/cdxgen/node_modules /tmp/cdx/node_modules && node /tmp/cdx/bin/cdxgen.js -t js --include-crypto --spec-version 1.7 -o /out/merged-t-js.json /app' > /dev/null 2>&1
  counts "$WORK/merged-t-js.json"
  algorithms cbom-uses-merged.json > "$WORK/a.json"
  algorithms "$WORK/merged-t-js.json" > "$WORK/b.json"
  cmp -s "$WORK/a.json" "$WORK/b.json" && echo "algorithm entries and their places in the code: the same as in step 9"

  step "12. One call written eight ways (variants/), read by the release and by the merged fix"
  docker run --rm --network none -v "$HERE/variants:/app:ro" -v "$WORK:/out" "$IMG" \
    --include-crypto --spec-version 1.7 -o /out/variants-release.json /app > /dev/null 2>&1
  merged "$HERE/variants" "$WORK" variants-merged.json > /dev/null
  printf 'file\tthe call\tthe release\tthe merged fix\n'
  for file in "$HERE"/variants/v*.js; do
    name=$(basename "$file")
    printf '%s\t%s\t%s\t%s\n' "$name" "$(sed -n '4p' "$file" | sed -e 's/^  return //' -e 's/;$//')" \
      "$(entries "$WORK/variants-release.json" "$name")" "$(entries "$WORK/variants-merged.json" "$name")"
  done
else
  echo
  echo "No checkout of cdxgen at commit $MERGED was given: the merged fix was not run."
fi

step "13. Schema check of the files"
validate cbom-uses.json
validate cbom-uses-no-keys.json
[ "$SETS" = released ] || validate cbom-uses-merged.json

if [ -z "$CBOMKIT" ] || ! git -C "$CBOMKIT" cat-file -e "$MAIN^{commit}" 2>/dev/null; then
  echo
  echo "No clone of CBOMkit was given: the three compliance checks were not run."
  rm -rf "$WORK"
  exit 0
fi

step "14. CBOMkit: versions, and the files it is given"
git -C "$CBOMKIT" log -1 --date=short --format='CBOMkit release 2.3.0: commit %h of %ad' "$RELEASE"
git -C "$CBOMKIT" log -1 --date=short --format='CBOMkit main: commit %h of %ad' "$MAIN"
docker image inspect "$OPA" --format 'image {{index .RepoDigests 0}}'
docker image inspect "$BACKEND" --format 'image {{index .RepoDigests 0}}'
docker image inspect "$DATABASE" --format 'image {{index .RepoDigests 0}}'
for set in $SETS; do
  source=cbom-uses.json
  [ "$set" = merged ] && source=cbom-uses-merged.json
  mkdir -p "$WORK/in/$set"
  cp "$source" "$WORK/in/$set/as-written.json"
  jq '.components |= map(select(.type == "cryptographic-asset"))' "$source" > "$WORK/in/$set/crypto-only.json"
  jq '.components |= map(select(.type == "cryptographic-asset" and .cryptoProperties.assetType == "algorithm"))' "$source" > "$WORK/in/$set/algorithms-only.json"
  for file in $FILES; do
    echo "$set/$file.json, from $source: $(jq '.components | length' "$WORK/in/$set/$file.json") components"
  done
done

step "15. The sample policy, opa/quantum_safe.rego, on Open Policy Agent"
git -C "$CBOMKIT" archive "$RELEASE" opa | tar -x -C "$WORK/policy-release"
git -C "$CBOMKIT" archive "$MAIN" opa | tar -x -C "$WORK/policy-main"
echo "\$ opa eval -d opa/ -i <file> 'data' --format pretty   (once per file and per version of the policy)"
failed=0
for version in release main; do
  for set in $SETS; do
    mkdir -p "$WORK/answers/policy-$version/$set"
    for file in $FILES; do
      opa "$version" eval -d opa/ -i "/in/$set/$file.json" 'data' --format pretty \
        > "$WORK/answers/policy-$version/$set/$file.json" 2>> "$WORK/policy-errors.txt" || failed=$((failed + 1))
    done
  done
done
echo "runs: $(find "$WORK/answers/policy-release" "$WORK/answers/policy-main" -name '*.json' | wc -l | tr -d ' '), failed: $failed, lines on stderr: $(wc -l < "$WORK/policy-errors.txt" | tr -d ' ')"

step "16. The backend of release 2.3.0 as the prod profile starts it: its own check"
docker network create --internal lab017 > /dev/null
docker run -d --name lab017-database --network lab017 --network-alias db \
  -e POSTGRES_DB=postgres -e POSTGRES_USER=cbomkit -e POSTGRES_PASSWORD=cbomkit \
  --tmpfs /var/lib/postgresql/data "$DATABASE" > /dev/null
tries=0
until docker exec lab017-database pg_isready -U cbomkit -d postgres > /dev/null 2>&1 || [ "$tries" -ge 60 ]; do
  tries=$((tries + 1))
  sleep 1
done
start_backend
ask backend
docker logs lab017-backend > "$WORK/backend.log" 2>&1
echo "exceptions in the backend's log:"
grep -E '^Caused by: ' "$WORK/backend.log" | sort | uniq -c | sed -E 's/^ +/  /'
docker rm -f -v lab017-backend > /dev/null 2>&1

step "17. The same backend as the ext-compliance profile starts it: the policy of release 2.3.0 on a policy server"
docker run -d --name lab017-opa --network lab017 --network-alias opa \
  -v "$WORK/policy-release/opa:/policies:ro" "$OPA" run --addr=0.0.0.0:8181 --server /policies > /dev/null
tries=0
until docker exec lab017-database wget -q -O /dev/null http://opa:8181/health 2> /dev/null || [ "$tries" -ge 60 ]; do
  tries=$((tries + 1))
  sleep 1
done
start_backend
ask backend-policy
cleanup

step "18. The local check of the frontend (frontend/src/helpers/compliance-local.js of release 2.3.0, under Node.js)"
git -C "$CBOMKIT" show "$RELEASE:frontend/src/helpers/compliance-local.js" > "$WORK/compliance-local.mjs"
echo "\$ node ../016-what-a-policy-reads-in-a-cbom/frontend-local.mjs compliance-local.mjs <the files> <answers>"
docker run --rm --network none -v "$WORK:/w" -v "$NOTE016/frontend-local.mjs:/frontend-local.mjs:ro" \
  --entrypoint node "$IMG" /frontend-local.mjs /w/compliance-local.mjs /w/in /w/answers/frontend

step "19. What the three checks answer to the CBOM of the release"
ours verdicts.mjs cases.json work released

if [ "$SETS" != released ]; then
  step "20. What the three checks answer to the CBOM of the merged fix"
  ours verdicts.mjs cases.json work merged
fi

rm -rf "$WORK"
