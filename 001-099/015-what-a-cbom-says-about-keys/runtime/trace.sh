#!/bin/sh
# Traces the four session programs with cdxgen's tracebom, and a control.
# Unlike the rest of the lab, this step needs a privileged container running as
# root: the tracer attaches eBPF probes. The network stays off.
#
# A traced run keeps no output of the program, so each program is also asked to
# write its line to a file under traces/. Inside the tracer's sandbox that file
# comes out empty: its existence is what shows the program reached its last line.
#
# Run it from the lab folder: sh runtime/trace.sh > results-runtime.txt 2>&1
set -u

IMG=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
HERE=$(pwd)
mkdir -p "$HERE/traces"
rm -f "$HERE"/traces/trace-*.json "$HERE"/traces/ran-*.txt

echo "== Versions"
date -u '+Run on %d %b %Y, %H:%M UTC'
docker image inspect "$IMG" --format 'image {{index .RepoDigests 0}}'
docker run --rm --network none --entrypoint sh "$IMG" -c 'echo "kernel $(uname -r), Node.js $(node --version), $(python3 --version)"'

echo
echo "== The four programs and the control, without tracing"
for here in ephemeral static; do
  for there in ephemeral static; do
    docker run --rm --network none -v "$HERE/runtime:/app:ro" --entrypoint node "$IMG" /app/sessions.js "$here" "$there"
  done
done
docker run --rm --network none -v "$HERE/runtime:/app:ro" --entrypoint python3 "$IMG" /app/control.py

echo
echo "== The same five, traced"
docker run --rm --privileged --user root --network none \
  -v "$HERE/runtime:/app:ro" -v "$HERE/traces:/out" --entrypoint sh "$IMG" -c '
  mount -t tracefs tracefs /sys/kernel/tracing 2>/dev/null
  cp -r /app /tmp/app && cd /tmp
  trace() {
    echo "\$ tracebom --cmd \"$1 /out/ran-$2.txt\" --write-paths /out --trace-crypto --crypto-probe-mode operations"
    node /opt/cdxgen/bin/tracebom.js --cmd "$1 /out/ran-$2.txt" --write-paths /out \
      --trace-crypto --crypto-probe-mode operations -o "/out/trace-$2.json" 2>&1 | grep -v "memory.max\|pids.max\|nsswitch"
  }
  for here in ephemeral static; do
    for there in ephemeral static; do
      trace "node /tmp/app/sessions.js $here $there" "$here-$there"
    done
  done
  trace "python3 /tmp/app/control.py" control-python
  echo
  echo "== Probes compiled into the tracer"
  strings -n 6 "$(find /opt/cdxgen/node_modules/.pnpm -name safer-exec-rt | head -1)" |
    grep -o -E "u(ret)?probe/[a-zA-Z0-9_]+" | sort -u | tr "\n" " "
  echo'

echo
echo "== What each trace holds"
for name in ephemeral-ephemeral ephemeral-static static-ephemeral static-static control-python; do
  printf '%s: ' "$name"
  if [ -e "$HERE/traces/ran-$name.txt" ]; then printf 'program reached its last line; '; else printf 'no sign that the program ran; '; fi
  jq -r '"\(.components | length) components (\([.components[] | .name] | join(", "))), \([.components[] | select(.type == "cryptographic-asset")] | length) cryptographic"' "$HERE/traces/trace-$name.json"
done
