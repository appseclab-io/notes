#!/bin/sh
# What the lab of note 020 found in badkeys, reduced to one RSA modulus as four keys (the exponents 65,537, 1 and
# 65,536, and 65,537 with one bit marked unused) in every kind of input badkeys reads from a file. A certificate with the exponent 1 or an even exponent
# ends badkeys in a Python traceback, and nothing after it in the same call is checked. The other nine kinds of
# input get an answer. The last step makes the one-line change on a copy of the package and runs it all again.
#
# Run it from this folder:
#   BADKEYS=/path/to/venv/bin/badkeys sh run.sh > results.txt 2>&1
# BADKEYS is the badkeys command of a virtual environment (pip install badkeys). It needs Python 3 with the
# package cryptography for the inputs, and openssl. Nothing is downloaded: every check runs but the blocklist.
# No private key is written, and the package in the virtual environment is not changed.
set -u
export PYTHONDONTWRITEBYTECODE=1

HERE=$(pwd)
BADKEYS=${BADKEYS:?set BADKEYS to the badkeys command of a virtual environment}
VENV_PYTHON="$(dirname "$BADKEYS")/python"

step() {
  echo
  echo "== $1"
}

# A traceback names the folder badkeys is installed in. Only the part from site-packages on is kept.
short() {
  sed -E 's#File "[^"]*/site-packages/#File ".../site-packages/#; s#File "[^"]*/bin/badkeys"#File ".../bin/badkeys"#; s#File "[^"]*/work/patched/#File ".../work/patched/#'
}

step "Versions"
date -u '+Run on %d %b %Y, %H:%M UTC'
"$VENV_PYTHON" -c 'import sys, badkeys, cryptography, OpenSSL; from importlib.metadata import version; from cryptography.hazmat.backends.openssl import backend; print("badkeys", version("badkeys") + ", cryptography", cryptography.__version__ + ", pyOpenSSL", OpenSSL.__version__ + ", Python", sys.version.split()[0] + ",", backend.openssl_version_text())'
echo "openssl command: $(openssl version | cut -d'(' -f1); $(uname -s) $(uname -m)"

rm -rf work
step "1. One modulus, four keys, ten kinds of input"
echo "\$ python3 make-inputs.py"
python3 -I make-inputs.py

step "2. What badkeys answers for each input"
echo "\$ python3 grid.py \$BADKEYS"
python3 -I grid.py "$BADKEYS"

step "3. The reproduction of the report, run as printed, with fixtures/even-exponent.crt"
mkdir -p work/as-printed
cp fixtures/even-exponent.crt work/as-printed/
echo "what openssl reads from the certificate: $(openssl x509 -in fixtures/even-exponent.crt -noout -text | grep -E 'Public-Key|Exponent' | sed 's/^ *//' | tr '\n' ' ')"
(cd work/as-printed && PATH="$(dirname "$BADKEYS"):$PATH" sh "$HERE/reproduce.sh" 2>&1 | grep -v -E '^[.+*-]+$|^-----$' | short | cut -c1-200)
for f in exponent-1 unused-bit; do
  echo "the same with fixtures/$f.crt: openssl reads $(openssl x509 -in fixtures/$f.crt -noout -text | grep Exponent | sed 's/^ *//'), and badkeys ends with: $("$BADKEYS" -c rsainvalid -a -j fixtures/$f.crt 2>&1 | tail -1)"
done

step "4. The one change, on a copy of the package: ValueError added to the except of the fallback"
PACKAGE=$("$VENV_PYTHON" -c 'import badkeys, os; print(os.path.dirname(badkeys.__file__))')
mkdir -p work/patched
cp -R "$PACKAGE" work/patched/badkeys
python3 -I - <<'EOF'
import pathlib
p = pathlib.Path("work/patched/badkeys/checks.py")
s = p.read_text()
old = "        except (OpenSSL.crypto.Error, cryptography.exceptions.UnsupportedAlgorithm):\n"
new = "        except (OpenSSL.crypto.Error, cryptography.exceptions.UnsupportedAlgorithm, ValueError):\n"
assert s.count(old) == 1
p.write_text(s.replace(old, new))
EOF
diff "$PACKAGE/checks.py" work/patched/badkeys/checks.py | sed 's/^/  /'
printf 'import sys\nsys.path.insert(0, "%s/work/patched")\nfrom badkeys.runcli import runcli\nruncli()\n' "$HERE" > work/patched/run.py
echo "\$ python3 grid.py \"python work/patched/run.py\""
python3 -I grid.py "$VENV_PYTHON $HERE/work/patched/run.py"
echo
echo "the certificate of the report, with the change:"
(cd work/as-printed && "$VENV_PYTHON" "$HERE/work/patched/run.py" -c rsainvalid -j even-exponent.crt good.crt 2>&1 | python3 -I -c '
import json, sys
for line in sys.stdin:
    d = json.loads(line)
    d.pop("n", None)
    print(" ", json.dumps(d)[:150])'; echo "  exit code $?")
echo "the three fixtures are the files the report embeds: $(shasum -a 256 fixtures/*.crt | cut -c1-12,65- | tr '\n' ' ')"
rm -rf work/as-printed
