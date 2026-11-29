#!/bin/sh
# Gives the two CBOMs that cdxgen 13.9.0 wrote in the lab of note 015 to the three
# compliance checks of CBOMkit: the sample policy on Open Policy Agent, the check
# inside the backend, and the local check of the frontend. Then it gives them the
# same entries one at a time, and with the label changed.
#
# Run it from this folder: sh run.sh /path/to/cbomkit > results.txt 2>&1
# It needs Docker, jq, git, Python 3 and Node.js 22 or newer, a clone of
# https://github.com/cbomkit/cbomkit and the lab of note 015 beside this folder.
# The policy runs in containers with the network off. The backend, its database and
# its policy server run on a Docker network with no route out and no published port.
set -u

OPA=openpolicyagent/opa@sha256:c3e940a236811f34a9bdf1b98e1a441db7f1ef81151a0bb4a9706467a11c8cd9
BACKEND=ghcr.io/cbomkit/cbomkit@sha256:20d37926b979d7c901d130fe8a4178c3f87601df4a69e66e366710f767f6b007
DATABASE=postgres@sha256:aa6cb33cf4c19c765cefcf48d96176258800870a9a1e930ad126200f9d825139
RELEASE=feace38c0e9b4ea196d8d026bf20476ed0a80a08
MAIN=b1bef1453676a91f99f1f493793515d5bd51953b

HERE=$(pwd)
NOTE015="$HERE/../015-what-a-cbom-says-about-keys"
CBOMKIT=${1:-}
WORK="$HERE/work"
URL='http://localhost:8081/api/v1/compliance/check?policyIdentifier=quantum_safe'

if [ -z "$CBOMKIT" ] || ! git -C "$CBOMKIT" cat-file -e "$MAIN^{commit}" 2>/dev/null; then
  echo "usage: sh run.sh /path/to/cbomkit   (a clone of https://github.com/cbomkit/cbomkit)"
  exit 1
fi

step() {
  echo
  echo "== $1"
}

tables() {
  python3 "$HERE/tables.py" "$HERE/inputs" "$WORK" "$@"
}

# opa <release|main> <arguments of opa>
opa() {
  policy="$1"
  shift
  docker run --rm --network none -v "$WORK/policy-$policy:/w:ro" -v "$WORK/in:/in:ro" -w /w "$OPA" "$@"
}

# The backend with the settings of the prod profile of the project's docker-compose.yaml.
# The address of the policy server is always set there; what changes is whether one answers.
start_backend() {
  echo "\$ docker run -d --name lab016-backend --network lab016 -e CBOMKIT_DB_TYPE=postgresql -e CBOMKIT_DB_JDBC_URL=jdbc:postgresql://db:5432/postgres -e CBOMKIT_PORT=8081 -e CBOMKIT_DB_USERNAME=cbomkit -e CBOMKIT_DB_PASSWORD=cbomkit -e CBOMKIT_FRONTEND_URL_CORS=http://localhost:8001 -e CBOMKIT_OPA_API_BASE=http://opa:8181 ghcr.io/cbomkit/cbomkit:2.3.0"
  docker run -d --name lab016-backend --network lab016 \
    -e CBOMKIT_DB_TYPE=postgresql -e CBOMKIT_DB_JDBC_URL=jdbc:postgresql://db:5432/postgres \
    -e CBOMKIT_PORT=8081 -e CBOMKIT_DB_USERNAME=cbomkit -e CBOMKIT_DB_PASSWORD=cbomkit \
    -e CBOMKIT_FRONTEND_URL_CORS=http://localhost:8001 -e CBOMKIT_OPA_API_BASE=http://opa:8181 \
    -v "$WORK/in:/in:ro" "$BACKEND" > /dev/null
  tries=0
  until docker logs lab016-backend 2>&1 | grep -q 'Listening on' || [ "$tries" -ge 120 ]; do
    tries=$((tries + 1))
    sleep 1
  done
  echo "what the backend logs when it starts:"
  docker logs lab016-backend 2>&1 | grep -E 'started in|compliance service' | sed -E 's/^[0-9-]+ [0-9:,]+ / /'
}

# ask <folder of the answers>: the request the frontend makes, once per file
ask() {
  echo "\$ curl -H 'Content-Type: application/json' --data-binary @<file> '$URL'   (once per file, from inside the backend's container)"
  for file in $FILES; do
    answer="$WORK/answers/$1/$file"
    mkdir -p "$(dirname "$answer")"
    docker exec lab016-backend curl -sS -o - -w '\n%{http_code}\n' -H 'Content-Type: application/json' \
      --data-binary "@/in/$file" "$URL" > "$answer.raw" 2> /dev/null
    tail -n 1 "$answer.raw" > "${answer%.json}.status"
    sed '$d' "$answer.raw" > "$answer"
    rm -f "$answer.raw"
  done
  tables backend-statuses "$1"
}

cleanup() {
  docker rm -f -v lab016-backend lab016-opa lab016-database > /dev/null 2>&1
  docker network rm lab016 > /dev/null 2>&1
}
trap cleanup EXIT
cleanup

rm -rf "$WORK"
mkdir -p "$WORK/in/full" "$WORK/answers" "$WORK/policy-release" "$WORK/policy-main"

step "Versions"
date -u '+Run on %d %b %Y, %H:%M UTC'
git -C "$CBOMKIT" log -1 --date=short --format='CBOMkit release 2.3.0: commit %h of %ad' "$RELEASE"
git -C "$CBOMKIT" log -1 --date=short --format='CBOMkit main: commit %h of %ad' "$MAIN"
echo "files of the compliance checks that differ between the two:"
git -C "$CBOMKIT" diff --stat=100 "$RELEASE" "$MAIN" -- opa src/main/java/com/ibm/infrastructure/compliance \
  src/main/java/com/ibm/usecases/compliance frontend/src/helpers | sed 's/^/ /'
docker image inspect "$OPA" --format 'image {{index .RepoDigests 0}}'
echo "Open Policy Agent $(opa main version | grep -E '^(Version|Rego Version)' | tr '\n' ' ')"
docker image inspect "$BACKEND" --format 'image {{index .RepoDigests 0}}'
docker image inspect "$DATABASE" --format 'image {{index .RepoDigests 0}}'
docker version --format 'Docker {{.Server.Version}}'
echo "$(jq --version), $(python3 --version), Node.js $(node --version)"

step "1. The two CBOMs of note 015, as cdxgen 13.9.0 wrote them"
cp "$NOTE015/upstream/cdxgen/cbom-primitive.json" "$NOTE015/cbom-keys.json" "$WORK/in/full/"
jq -r '"\(input_filename | split("/") | last): CycloneDX \(.specVersion), written by \(.metadata.tools.components[0].name) \(.metadata.tools.components[0].version)"' \
  "$WORK/in/full/cbom-primitive.json" "$WORK/in/full/cbom-keys.json"

step "2. The small inputs"
echo "\$ python3 make-inputs.py ../015-what-a-cbom-says-about-keys/upstream/cdxgen/cbom-primitive.json ../015-what-a-cbom-says-about-keys/cbom-keys.json inputs"
rm -rf "$HERE/inputs"
python3 "$HERE/make-inputs.py" "$NOTE015/upstream/cdxgen/cbom-primitive.json" "$NOTE015/cbom-keys.json" "$HERE/inputs"
cp -R "$HERE/inputs/crypto-only" "$HERE/inputs/min" "$HERE/inputs/twin" "$HERE/inputs/control" "$WORK/in/"
tables cboms
FILES=$(cd "$WORK/in" && find . -name '*.json' | sed 's|^\./||' | sort)

step "3. The sample policy, opa/quantum_safe.rego, on Open Policy Agent"
git -C "$CBOMKIT" archive "$RELEASE" opa | tar -x -C "$WORK/policy-release"
git -C "$CBOMKIT" archive "$MAIN" opa | tar -x -C "$WORK/policy-main"
echo "\$ opa test opa/ -v   (the project's own tests, policy of main)"
opa main test opa/ -v | grep -E 'PASS|FAIL' | sed -E 's/ \([^)]*\)$//' | sort
echo "\$ opa eval -d opa/ -i <file> 'data' --format pretty   (once per file and per version of the policy)"
failed=0
for version in release main; do
  for file in $FILES; do
    mkdir -p "$(dirname "$WORK/answers/policy-$version/$file")"
    opa "$version" eval -d opa/ -i "/in/$file" 'data' --format pretty \
      > "$WORK/answers/policy-$version/$file" 2>> "$WORK/policy-errors.txt" || failed=$((failed + 1))
  done
done
echo "runs: $(find "$WORK/answers/policy-release" "$WORK/answers/policy-main" -name '*.json' | wc -l | tr -d ' '), failed: $failed, lines on stderr: $(wc -l < "$WORK/policy-errors.txt" | tr -d ' ')"
echo
echo "cbom-primitive.json"
tables policy cbom-primitive
echo
echo "cbom-keys.json"
tables policy cbom-keys

step "4. Why an entry with no primitive gets no finding (policy of main, inputs/control/06-rsa-empty-algorithm-properties.json)"
for query in 'data.policies.is_algorithm(input.components[0])' \
  'not data.policies.is_asymmetric(input.components[0])' \
  '{"value": input.components[0].cryptoProperties.algorithmProperties.primitive}'; do
  printf '%s  =>  ' "$query"
  opa main eval -d opa/ -i /in/control/06-rsa-empty-algorithm-properties.json "$query" --format pretty
done

step "5. The backend of release 2.3.0 as the prod profile starts it: no policy server"
echo "\$ docker network create --internal lab016"
docker network create --internal lab016 > /dev/null
echo "\$ docker run -d --name lab016-database --network lab016 --network-alias db -e POSTGRES_DB=postgres -e POSTGRES_USER=cbomkit -e POSTGRES_PASSWORD=cbomkit --tmpfs /var/lib/postgresql/data postgres:16-alpine"
docker run -d --name lab016-database --network lab016 --network-alias db \
  -e POSTGRES_DB=postgres -e POSTGRES_USER=cbomkit -e POSTGRES_PASSWORD=cbomkit \
  --tmpfs /var/lib/postgresql/data "$DATABASE" > /dev/null
tries=0
until docker exec lab016-database pg_isready -U cbomkit -d postgres > /dev/null 2>&1 || [ "$tries" -ge 60 ]; do
  tries=$((tries + 1))
  sleep 1
done
start_backend
ask backend
docker logs lab016-backend > "$WORK/backend.log" 2>&1
echo "NullPointerException in the backend's log: $(grep -c '^Caused by: java.lang.NullPointerException' "$WORK/backend.log") times"
grep -m 1 '^Caused by: java.lang.NullPointerException' "$WORK/backend.log" | sed 's/^/ /'
grep -m 1 'BasicQuantumSafeComplianceService.evaluate' "$WORK/backend.log" | sed -E 's/^[[:space:]]+/ /'
echo "the body of an answer with HTTP 500 (inputs/control/05-library.json):"
grep -v '^[[:space:]]*$' "$WORK/answers/backend/control/05-library.json" | sed 's/^/ /'
docker rm -f -v lab016-backend > /dev/null 2>&1
echo
echo "cbom-primitive.json"
tables backend cbom-primitive
echo
echo "cbom-keys.json"
tables backend cbom-keys

step "6. The same backend as the ext-compliance profile starts it: the policy of release 2.3.0 on a policy server"
echo "\$ docker run -d --name lab016-opa --network lab016 --network-alias opa -v <opa/ of release 2.3.0>:/policies:ro openpolicyagent/opa:1.15.1 run --addr=0.0.0.0:8181 --server /policies"
docker run -d --name lab016-opa --network lab016 --network-alias opa \
  -v "$WORK/policy-release/opa:/policies:ro" "$OPA" run --addr=0.0.0.0:8181 --server /policies > /dev/null
tries=0
until docker exec lab016-database wget -q -O /dev/null http://opa:8181/health 2> /dev/null || [ "$tries" -ge 60 ]; do
  tries=$((tries + 1))
  sleep 1
done
start_backend
ask backend-policy
docker logs lab016-backend > "$WORK/backend-policy.log" 2>&1
echo "NullPointerException in the backend's log: $(grep -c '^Caused by: java.lang.NullPointerException' "$WORK/backend-policy.log") times"
cleanup
echo
echo "cbom-primitive.json"
tables backend-policy cbom-primitive
echo
echo "cbom-keys.json"
tables backend-policy cbom-keys

step "7. The local check of the frontend (frontend/src/helpers/compliance-local.js of release 2.3.0, under Node.js)"
git -C "$CBOMKIT" show "$RELEASE:frontend/src/helpers/compliance-local.js" > "$WORK/compliance-local.mjs"
echo "\$ node frontend-local.mjs compliance-local.mjs <the same files> <answers>"
node "$HERE/frontend-local.mjs" "$WORK/compliance-local.mjs" "$WORK/in" "$WORK/answers/frontend"
tables frontend

step "8. Twins: the same entry, cut to the fields the checks read, with the primitive its algorithm has"
tables twins

step "9. Controls: components written by hand, with no OID"
tables controls

step "10. The smallest inputs, and what they get"
tables smallest

rm -rf "$WORK"
