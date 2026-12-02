#!/bin/sh
# The twelve certificates of step 8 as a table, one row each: the size of the public exponent, whether NIST SP 800-56B
# Rev. 2 allows it for a key that encrypts or carries a key (65,537 <= e < 2^256), and whether each CBOM lists the
# certificate. It reads only the two CBOMs of step 8, so it gives the same rows every time it reads the same files.
#
# usage: sh exponents-csv.sh <sizes ...> > exponents.csv      (run.sh calls it after step 8)
#
# make-exponents.py uses e = 65,537 for the 17-bit size and a random odd e of the given size for every other one, so
# a size from 17 to 256 bits is inside the range, and a larger one is not.
set -u

HERE=$(cd "$(dirname "$0")" && pwd)

listed() {
  if [ ! -f "$HERE/cbom-exponents-$1.json" ]; then
    echo 'not run'
    return
  fi
  count=$(jq -r --arg n "e $2 bits" '[.components[] | select(.cryptoProperties.assetType == "certificate" and .name == $n)] | length' "$HERE/cbom-exponents-$1.json")
  if [ "$count" -gt 0 ]; then echo listed; else echo 'left out'; fi
}

echo 'certificate,exponent_bits,nist_sp_800_56b,release,merged'
for bits in "$@"; do
  if [ "$bits" -ge 17 ] && [ "$bits" -le 256 ]; then range=allowed; else range='not allowed'; fi
  printf 'e-%04d.crt,%s,%s,%s,%s\n' "$bits" "$bits" "$range" "$(listed release "$bits")" "$(listed merged "$bits")"
done
