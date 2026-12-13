#!/usr/bin/env bash
# Scans the Python cases and the Python control with a SonarQube server that has the
# sonar-cryptography plugin, as lab 013 and a later lab did for Java. The plugin writes
# cbom.json in the scanned folder; it is copied to cboms/python-sonar.json, and what
# the scanner says of itself (server, profile, files analysed; no paths) to
# cboms/python-sonar.txt. The
# scan reads copies of cases/python and controls/python in work/sonar/, so the
# paths in the CBOM are the lab's; a pom.xml with no build lets the Maven scanner
# (sonar-maven-plugin 5.9.0.7382, from the local Maven repository) run offline.
#
#   SONAR_HOST_URL=https://sonar.example.com ./sonar-scan.sh
#
# The server needs a project notes-liboqs-python bound to a Python quality profile
# with the rule "Cryptographic Inventory (CBOM)" (sonar-python-crypto:Inventory).
# The token is read from SONAR_TOKEN, or asked for without echo when it is unset.
# The crypto plugin has no rules for Rust, so the Rust cases are not scanned here.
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
# A scan that writes no CBOM must not leave the last one in place.
rm -f cboms/python-sonar.json cboms/python-sonar.txt
rm -rf work/sonar && mkdir -p work/sonar/cases work/sonar/controls
cp -R cases/python work/sonar/cases/ && cp -R controls/python work/sonar/controls/
cat > work/sonar/pom.xml <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>io.appseclab.notes</groupId>
  <artifactId>notes-liboqs-python</artifactId>
  <version>1</version>
  <packaging>pom</packaging>
  <properties>
    <sonar.projectKey>notes-liboqs-python</sonar.projectKey>
    <sonar.sources>cases/python,controls/python</sonar.sources>
    <sonar.python.version>3.12</sonar.python.version>
    <!-- work/ is in .gitignore: without these, Sonar skips every file as ignored by git. -->
    <sonar.scm.disabled>true</sonar.scm.disabled>
    <sonar.scm.exclusions.disabled>true</sonar.scm.exclusions.disabled>
  </properties>
</project>
EOF
(cd work/sonar && mvn -o -B -l ../sonar-python.log org.sonarsource.scanner.maven:sonar-maven-plugin:5.9.0.7382:sonar \
  -Dsonar.host.url="${SONAR_HOST_URL}")
code=$?
echo "exit ${code}"
if [ -f work/sonar/cbom.json ]; then
  cp work/sonar/cbom.json cboms/python-sonar.json && echo "cboms/python-sonar.json written"
else
  echo "The scan wrote no cbom.json." >&2
  [ "${code}" -eq 0 ] && code=1
fi
grep -o -E 'Communicating with .*|Quality profile for py: .*|Sonar Cryptography initialized.*|[0-9]+(/[0-9]+)? source files (to be analyzed|have been analyzed)$' work/sonar-python.log \
  | awk '!seen[$0]++' > cboms/python-sonar.txt && echo "cboms/python-sonar.txt written"
exit "${code}"
