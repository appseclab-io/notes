#!/usr/bin/env bash
# Scans the Java cases with one sonar-cryptography release on a throwaway SonarQube
# Community Build 26.4.0 in Docker, the server version of sonar-scan.sh. The scanner
# runs in a container on a network with no route out, Maven is offline (-o), and the
# project is a copy. The server and its password are gone at the end.
#
#   M2_VOLUME=<docker volume with a warm ~/.m2> MAVEN_DIST=<maven folder> \
#     ./sonar-rescan.sh 2.1.0 /path/to/sonar-cryptography-plugin-2.1.0.jar
#
# Writes cboms/java-sonar-<release>.json.
set -u
V=${1:?release}; JAR=${2:?plugin jar}
: "${M2_VOLUME:?}" "${MAVEN_DIST:?}"
HERE=$(cd "$(dirname "$0")" && pwd)
echo "plugin jar sha256 $(shasum -a 256 "$JAR" | cut -d' ' -f1)"
NAME=slh028-sonar; NET=slh028; INT=slh028-int; PORT=${PORT:-19328}; URL=http://127.0.0.1:$PORT
W=$HERE/work/sonar-$V
rm -rf "$W" && mkdir -p "$W" && cp -R "$HERE/cases/java" "$W/java" && rm -rf "$W/java/target"
cleanup() { docker rm -f "$NAME" >/dev/null 2>&1; docker network rm "$NET" "$INT" >/dev/null 2>&1; }
trap cleanup EXIT
cleanup
docker network create "$NET" >/dev/null && docker network create --internal "$INT" >/dev/null || exit 2
docker create --name "$NAME" --network "$NET" -p "127.0.0.1:$PORT:9000" sonarqube:26.4.0.121862-community@sha256:bd377c7955e6f8deceb865f1661f12e5b434732b1f223e32dfc91a5164e7bec5 >/dev/null || exit 2
docker cp "$JAR" "$NAME:/opt/sonarqube/extensions/plugins/" >/dev/null && docker network connect "$INT" "$NAME" && docker start "$NAME" >/dev/null || exit 2
up=; for _ in $(seq 100); do curl -s "$URL/api/system/status" | grep -q '"UP"' && up=1 && break; sleep 3; done
[ -n "$up" ] || { echo "server not up"; docker logs --tail 20 "$NAME"; exit 2; }
PW="Gx$(openssl rand -hex 12)!"
curl -sf -u admin:admin -X POST "$URL/api/users/change_password" -d login=admin -d previousPassword=admin --data-urlencode "password=$PW" || exit 2
A=(-sf -u "admin:$PW")
curl "${A[@]}" "$URL/api/plugins/installed" | jq -r '.plugins[] | select(.key == "java" or (.key | test("crypt"))) | "plugin \(.key) \(.version)"' | tee "$W/plugins.txt"
SW=$(curl "${A[@]}" "$URL/api/qualityprofiles/search?language=java" | jq -r '.profiles[] | select(.name == "Sonar way") | .key')
QP=$(curl "${A[@]}" -X POST "$URL/api/qualityprofiles/copy" --data-urlencode "fromKey=$SW" --data-urlencode "toName=Sonar way + CBOM" | jq -r .key)
RULES=$(for r in $(curl "${A[@]}" "$URL/api/rules/repositories?language=java" | jq -r '.repositories[].key | select(test("crypt"))'); do curl "${A[@]}" "$URL/api/rules/search?repositories=$r&ps=100" | jq -r ".rules[].key" | grep ":Inventory$"; done)
[ -n "$RULES" ] || { echo "no plugin rules"; exit 2; }
for r in $RULES; do echo "rule $r"; curl "${A[@]}" -X POST "$URL/api/qualityprofiles/activate_rule" --data-urlencode "key=$QP" --data-urlencode "rule=$r" || exit 2; done
curl "${A[@]}" -X POST "$URL/api/qualityprofiles/set_default" -d language=java --data-urlencode "qualityProfile=Sonar way + CBOM" || exit 2
SONAR_TOKEN=$(curl "${A[@]}" -X POST "$URL/api/user_tokens/generate" -d name=scan -d type=GLOBAL_ANALYSIS_TOKEN | jq -r .token); export SONAR_TOKEN
docker run --rm --network "$INT" -e SONAR_TOKEN -e MAVEN_HOME=/opt/maven -v "$MAVEN_DIST:/opt/maven:ro" -v "$W:/work" -v "$M2_VOLUME:/root/.m2" -w /work/java eclipse-temurin:27-jdk@sha256:efb718e704212897cae823d91ac5cc9ce4597419c39449299faee2eadbc8294a \
  /opt/maven/bin/mvn -B -o -l /work/maven.log compile org.sonarsource.scanner.maven:sonar-maven-plugin:5.9.0.7382:sonar -Dsonar.host.url="http://$NAME:9000" -Dsonar.projectKey=notes-slh-dsa-java
code=$?; echo "scan exit $code"
[ "$code" -eq 0 ] && [ -f "$W/java/cbom.json" ] && cp "$W/java/cbom.json" "$HERE/cboms/java-sonar-$V.json" && echo "cboms/java-sonar-$V.json written" || { tail -20 "$W/maven.log"; exit 1; }
