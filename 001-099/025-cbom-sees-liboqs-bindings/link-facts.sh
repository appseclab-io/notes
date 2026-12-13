#!/bin/sh
# For every program r001..r104 in a folder of cargo's output, one line of link.tsv:
# the shared libraries it needs (NEEDED, readelf), whether it carries liboqs's
# OQS_version itself (1: a symbol it defines, nm; 0: it takes it from a liboqs.so)
# and its size. Every program calls OQS_version, so a 1 means liboqs is inside it.
# build.sh runs it in the cdxgen image after each build.
#   sh link-facts.sh /target/release > /work/link.tsv
for b in "$1"/r[0-9][0-9][0-9]; do
  [ -f "$b" ] || continue
  needed=$(readelf -d "$b" | sed -n "s/.*(NEEDED).*\[\(.*\)\]/\1/p" | sort | paste -sd, -)
  defines=$(nm --defined-only "$b" 2>/dev/null | grep -c " T OQS_version$")
  printf "%s\t%s\t%s\t%s\n" "$(basename "$b")" "$needed" "$defines" "$(stat -c %s "$b")"
done
