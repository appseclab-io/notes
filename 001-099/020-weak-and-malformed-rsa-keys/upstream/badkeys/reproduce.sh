#!/bin/sh
# The reproduction printed in the report, as printed. It needs badkeys 0.0.22, openssl, and even-exponent.crt
# (in fixtures/, and in the report) in the current folder. It writes no private key.
openssl req -x509 -newkey rsa:2048 -nodes -keyout /dev/null \
  -subj /CN=good -days 30 -out good.crt
badkeys -c rsainvalid -a -j even-exponent.crt good.crt
echo "exit code $?"
badkeys -c rsainvalid -a -j good.crt even-exponent.crt
echo "exit code $?"
