#!/bin/sh
# Gives eight one- and two-component CBOMs to the compliance check of CBOMkit: first as
# the backend of release 2.3.0 answers by default, then to the sample policy alone, then
# to the same backend with the sample policy on a policy server.
#
# Run it from this folder: sh run.sh /path/to/cbomkit > results.txt 2>&1
# It needs Docker, jq, git, Node.js 22 or newer and a clone of https://github.com/cbomkit/cbomkit.
# The policy runs in containers with the network off. The backend, its database and its
# policy server run on a Docker network with no route out and no published port.
set -u

OPA=openpolicyagent/opa@sha256:c3e940a236811f34a9bdf1b98e1a441db7f1ef81151a0bb4a9706467a11c8cd9
BACKEND=ghcr.io/cbomkit/cbomkit@sha256:20d37926b979d7c901d130fe8a4178c3f87601df4a69e66e366710f767f6b007
DATABASE=postgres@sha256:aa6cb33cf4c19c765cefcf48d96176258800870a9a1e930ad126200f9d825139
RELEASE=feace38c0e9b4ea196d8d026bf20476ed0a80a08
MAIN=b1bef1453676a91f99f1f493793515d5bd51953b

HERE=$(pwd)
CBOMKIT=${1:-}
WORK="$HERE/work"
URL='http://localhost:8081/api/v1/compliance/check?policyIdentifier=quantum_safe'
FILES='library rsa-pke rsa-pke-and-library asset-without-crypto-properties rsa-no-primitive rsa-no-algorithm-properties aes-no-primitive aes-ae'
LEVELS='{"1": "Not Quantum Safe", "2": "Unknown", "3": "Quantum Safe", "4": "Not Applicable"}'

if [ -z "$CBOMKIT" ] || ! git -C "$CBOMKIT" cat-file -e "$MAIN^{commit}" 2>/dev/null; then
  echo "usage: sh run.sh /path/to/cbomkit   (a clone of https://github.com/cbomkit/cbomkit)"
  exit 1
fi

step() {
  echo
  echo "== $1"
}

# opa <release|main> <arguments of opa>
opa() {
  policy="$1"
  shift
  docker run --rm --network none -v "$WORK/policy-$policy:/w:ro" -v "$HERE/inputs:/in:ro" -w /w "$OPA" "$@"
}

# The backend with the settings of the prod profile of the project's docker-compose.yaml.
start_backend() {
  docker run -d --name lab016-backend --network lab016 \
    -e CBOMKIT_DB_TYPE=postgresql -e CBOMKIT_DB_JDBC_URL=jdbc:postgresql://db:5432/postgres \
    -e CBOMKIT_PORT=8081 -e CBOMKIT_DB_USERNAME=cbomkit -e CBOMKIT_DB_PASSWORD=cbomkit \
    -e CBOMKIT_FRONTEND_URL_CORS=http://localhost:8001 -e CBOMKIT_OPA_API_BASE=http://opa:8181 \
    -v "$HERE/inputs:/in:ro" "$BACKEND" > /dev/null
  tries=0
  until docker logs lab016-backend 2>&1 | grep -q 'Listening on' || [ "$tries" -ge 120 ]; do
    tries=$((tries + 1))
    sleep 1
  done
  docker logs lab016-backend 2>&1 | grep -E 'started in|compliance service' | sed -E 's/^[0-9-]+ [0-9:,]+ / /'
}

# One line per file: the status, and what the answer says.
ask() {
  echo "\$ curl -H 'Content-Type: application/json' --data-binary @<file> '$URL'"
  for name in $FILES; do
    docker exec lab016-backend curl -sS -o - -w '\n%{http_code}\n' -H 'Content-Type: application/json' \
      --data-binary "@/in/$name.json" "$URL" > "$WORK/answer.raw" 2> /dev/null
    status=$(tail -n 1 "$WORK/answer.raw")
    if [ "$status" = 200 ]; then
      printf '%s.json\tHTTP %s\t%s\n' "$name" "$status" "$(sed '$d' "$WORK/answer.raw" | jq -c --argjson levels "$LEVELS" \
        '{findings: [.findings[] | {bomRef, level: $levels[.levelId | tostring]}], globalComplianceStatus}')"
    else
      printf '%s.json\tHTTP %s\n' "$name" "$status"
    fi
  done
}

cleanup() {
  docker rm -f -v lab016-backend lab016-opa lab016-database > /dev/null 2>&1
  docker network rm lab016 > /dev/null 2>&1
}
trap cleanup EXIT
cleanup

rm -rf "$WORK"
mkdir -p "$WORK/policy-release" "$WORK/policy-main"
git -C "$CBOMKIT" archive "$RELEASE" opa | tar -x -C "$WORK/policy-release"
git -C "$CBOMKIT" archive "$MAIN" opa | tar -x -C "$WORK/policy-main"

step "Versions"
date -u '+Run on %d %b %Y, %H:%M UTC'
git -C "$CBOMKIT" log -1 --date=short --format='CBOMkit release 2.3.0: commit %h of %ad' "$RELEASE"
git -C "$CBOMKIT" log -1 --date=short --format='CBOMkit main: commit %h of %ad' "$MAIN"
docker image inspect "$BACKEND" --format 'image {{index .RepoDigests 0}}'
docker image inspect "$OPA" --format 'image {{index .RepoDigests 0}}'
echo "Open Policy Agent $(opa main version | grep -E '^(Version|Rego Version)' | tr '\n' ' ')"
docker image inspect "$DATABASE" --format 'image {{index .RepoDigests 0}}'
docker version --format 'Docker {{.Server.Version}}'

step "1. The backend's own check: release 2.3.0, no policy server (the prod profile)"
docker network create --internal lab016 > /dev/null
docker run -d --name lab016-database --network lab016 --network-alias db \
  -e POSTGRES_DB=postgres -e POSTGRES_USER=cbomkit -e POSTGRES_PASSWORD=cbomkit \
  --tmpfs /var/lib/postgresql/data "$DATABASE" > /dev/null
tries=0
until docker exec lab016-database pg_isready -U cbomkit -d postgres > /dev/null 2>&1 || [ "$tries" -ge 60 ]; do
  tries=$((tries + 1))
  sleep 1
done
start_backend
ask
docker logs lab016-backend > "$WORK/backend.log" 2>&1
echo "NullPointerException in the backend's log: $(grep -c '^Caused by: java.lang.NullPointerException' "$WORK/backend.log") times"
grep -m 1 '^Caused by: java.lang.NullPointerException' "$WORK/backend.log" | sed 's/^/ /'
grep -m 1 'BasicQuantumSafeComplianceService.evaluate' "$WORK/backend.log" | sed -E 's/^[[:space:]]+/ /'
echo "the body of the answer to library.json:"
docker exec lab016-backend curl -sS -H 'Content-Type: application/json' --data-binary @/in/library.json "$URL" \
  | grep -v '^[[:space:]]*$' | sed -E 's/^/ /; s/Error id .*/Error id <id>/'
echo "the next request is answered: $(docker exec lab016-backend curl -sS -o /dev/null -w 'HTTP %{http_code}' -H 'Content-Type: application/json' --data-binary @/in/rsa-pke.json "$URL")"
echo "the command of the report, run in the folder of the files:"
printf '%s\n' "\$ curl -sS -o /dev/null -w '%{http_code}\n' -H 'Content-Type: application/json' --data-binary @library.json '$URL'"
docker exec -w /in lab016-backend curl -sS -o /dev/null -w '%{http_code}\n' -H 'Content-Type: application/json' \
  --data-binary @library.json "$URL"
docker rm -f -v lab016-backend > /dev/null 2>&1

step "2. The sample policy alone, opa/quantum_safe.rego"
echo "\$ opa eval -d opa/ -i <file> 'data.policies.quantum_safe.findings' --format pretty"
for version in release main; do
  for name in $FILES; do
    printf '%s\t%s.json\t' "$version" "$name"
    opa "$version" eval -d opa/ -i "/in/$name.json" 'data.policies.quantum_safe.findings' --format pretty \
      | jq -c 'map({"bom-ref": .["bom-ref"], rule, result})'
  done
done

step "3. Why rsa-no-primitive.json gets no finding (policy of main)"
for query in 'data.policies.is_algorithm(input.components[0])' \
  'not data.policies.is_asymmetric(input.components[0])' \
  '{"value": input.components[0].cryptoProperties.algorithmProperties.primitive}'; do
  printf '%s  =>  ' "$query"
  opa main eval -d opa/ -i /in/rsa-no-primitive.json "$query" --format pretty
done

step "4. The same backend with the policy of release 2.3.0 on a policy server (the ext-compliance profile)"
docker run -d --name lab016-opa --network lab016 --network-alias opa \
  -v "$WORK/policy-release/opa:/policies:ro" "$OPA" run --addr=0.0.0.0:8181 --server /policies > /dev/null
tries=0
until docker exec lab016-database wget -q -O /dev/null http://opa:8181/health 2> /dev/null || [ "$tries" -ge 60 ]; do
  tries=$((tries + 1))
  sleep 1
done
start_backend
ask
cleanup

step "5. The frontend's local check (frontend/src/helpers/compliance-local.js of release 2.3.0, under Node.js)"
git -C "$CBOMKIT" show "$RELEASE:frontend/src/helpers/compliance-local.js" > "$WORK/compliance-local.mjs"
node "$HERE/../../frontend-local.mjs" "$WORK/compliance-local.mjs" "$HERE/inputs" "$WORK/frontend" > /dev/null
for name in $FILES; do
  printf '%s.json\t%s\n' "$name" "$(jq -c --argjson levels "$LEVELS" \
    '{findings: [.findings[] | {bomRef, level: $levels[.levelId | tostring]}], globalComplianceStatus}' "$WORK/frontend/$name.json")"
done

rm -rf "$WORK"
