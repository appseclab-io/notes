#!/bin/sh
# Lab 023: does the CBOM show which certificate chains Chrome stops trusting on 15 March 2027?
# Builds the grid and the stress cases, checks the oracle against OpenSSL, scans every
# repository with cdxgen 13.9.0, the cdxgen master (commit in run-tools.sh) and
# CBOMkit-theia, and prints the comparison.
#
#   sh run.sh /path/to/cdxgen-checkout > results.txt 2>&1
HERE=$(cd "$(dirname "$0")" && pwd); cd "$HERE" || exit 1
echo "== Versions"
/opt/homebrew/bin/openssl version
python3 -c 'import cryptography, sys; print("pyca/cryptography", cryptography.__version__, "Python", sys.version.split()[0])'
echo
echo "== Build"
python3 -I make-chains.py && python3 -I make-stress.py || exit 1
echo
echo "== The oracle"
python3 -I oracle.py repos/named/der && python3 -I oracle.py repos/neutral/der || exit 1
python3 -I check-oracle.py || exit 1
echo
echo "== Tools"
sh run-tools.sh "$1" || exit 1
echo
echo "== Grid: one line per tool, naming and format"
python3 -I read-results.py
echo
echo "== Stress"
python3 -I read-stress.py
