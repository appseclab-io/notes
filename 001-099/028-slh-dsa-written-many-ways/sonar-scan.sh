#!/usr/bin/env bash
# Scans the Java cases (cases/java, a Maven project) with a SonarQube server that
# has the sonar-cryptography plugin, as the lab of note 013 did. The plugin writes
# cbom.json in the scanned folder; it is copied to cboms/java-sonar.json.
#
#   SONAR_HOST_URL=https://sonar.example.com ./sonar-scan.sh
#
# The server needs a project notes-slh-dsa-java on a Java quality profile with the
# rule "Cryptographic Inventory (CBOM)". The token is read from SONAR_TOKEN, or asked
# for without echo when it is unset. Maven downloads its plugins the first time.
set -u
: "${SONAR_HOST_URL:?set SONAR_HOST_URL to the address of your SonarQube}"
if [ -z "${SONAR_TOKEN:-}" ]; then
  read -r -s -p "SonarQube token: " SONAR_TOKEN
  echo
  export SONAR_TOKEN
fi
[ -n "${SONAR_TOKEN}" ] || { echo "No token given, nothing was scanned." >&2; exit 2; }
cd "$(dirname "$0")" || exit 2
mkdir -p cboms work
rm -f cases/java/cbom.json
(cd cases/java && mvn -B -l ../../work/sonar-java.log compile \
  org.sonarsource.scanner.maven:sonar-maven-plugin:5.9.0.7382:sonar \
  -Dsonar.host.url="${SONAR_HOST_URL}" -Dsonar.projectKey=notes-slh-dsa-java)
code=$?
echo "exit ${code}"
[ -f cases/java/cbom.json ] && mv cases/java/cbom.json cboms/java-sonar.json && echo "cboms/java-sonar.json written"
rm -rf cases/java/target
exit "${code}"
