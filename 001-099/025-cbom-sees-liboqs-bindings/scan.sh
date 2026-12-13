#!/bin/sh
# Scans the lab with cdxgen 13.9.0 (its image), cdxgen master at SOURCE (run from a
# checkout, inside the same image) and CBOMkit-theia. Every container runs with the
# network off. Each cdxgen scan of source reads a fresh writable copy of its folder
# (work/scan-src/), as on a developer's machine, where cdxgen and its helpers write
# next to the sources. What the scans would download comes from TOOLS instead: the
# crates (cargo-home, CARGO_NET_OFFLINE) and the wheels (PIP_NO_INDEX,
# PIP_FIND_LINKS). CMake from the tools of an earlier lab and libclang are there too, so
# the `cargo check` of --deep builds oqs-sys as build.sh does, and, as there, in the
# container's own target folder (CARGO_TARGET_DIR; cdxgen finds it through `cargo
# metadata`): in the mounted copy, rustc now and then missed a crate it had just built.
#
#   cases-<v>.json              cdxgen --include-crypto on cases/ (Rust and Python
#                               together), as lab 013 and the labs after it scanned
#   rust-cbom-<v>.json          cbom -t rust on cases/rust
#   python-cbom-<v>.json        cbom -t python on cases/python
#   rust-vendored-cbom-<v>.json cbom -t rust on cases/rust with the dependency on
#                               oqs written with features = ["vendored"] (scanned,
#                               not built: build C has the same feature)
#   controls-<lang>-cbom-<v>.json  cbom on controls/rust and controls/python
#   bin-<id>-<v>.json           cdxgen -t binary --include-crypto on work/bins/<id>/
#                               (r001 of each build of build.sh)
#   cases-theia.json            CBOMkit-theia dir on cases/
# cbom is cdxgen's command for a CBOM: --include-crypto --evidence --deep, and the
# formulation section. <v> is 13.9.0 or SOURCE. Writes cboms/ and work/scan/*.log.
#
#   TOOLS=/path/to/031/tools TOOLS028=/path/to/028/tools sh scan.sh /path/to/cdxgen-checkout
# The checkout must be at SOURCE, with its node_modules installed (ours: a copy of
# the checkout with pnpm install run once, kept apart from the source tree).
set -u
IMG=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
THEIA=ghcr.io/cbomkit/cbomkit-theia@sha256:a8ff14d704bee22b3b870555c9178ca82d2318320e5ed759ebfd8e30b6fa6981
SOURCE=cdb9f7ae7
HERE=$(pwd)
TOOLS=${TOOLS:?set TOOLS to the folder with cargo-home/ and wheels/}
TOOLS028=${TOOLS028:?set TOOLS028 to the tools folder of an earlier lab}
CDXGEN=${1:?usage: sh scan.sh /path/to/cdxgen-checkout}
[ "$(git -C "$CDXGEN" rev-parse --short=9 HEAD)" = "$SOURCE" ] || { echo "the checkout is not at $SOURCE"; exit 1; }
SRC=$HERE/work/scan-src

# scan <release|master> <cbom|cdxgen> <folder> <output> [options]: a writable copy of
# the folder, scanned by the command of that cdxgen.
scan() {
  version=$1 command=$2 dir=$3 name=$4
  shift 4
  rm -rf "${SRC:?}/$name" && mkdir -p "$SRC/$name" && cp -R "$dir/." "$SRC/$name/"
  if [ "$version" = release ]; then run="/opt/bin/$command"; else run="node /tmp/$command"; fi
  docker run --rm --network none -v "$SRC/$name:/app" -v "$HERE/cboms:/out" -v "$TOOLS:/tools:ro" -v "$TOOLS028:/tools028:ro" \
    -v "$CDXGEN:/opt/cdxgen-src:ro" -e CARGO_NET_OFFLINE=true -e PIP_NO_INDEX=1 -e PIP_FIND_LINKS=/tools/wheels \
    -e LIBCLANG_PATH=/usr/lib -e CARGO_TARGET_DIR=/tmp/target --entrypoint sh "$IMG" -c '
    cp -R /tools/cargo-home /tmp/cargo-home && export CARGO_HOME=/tmp/cargo-home
    export PATH=/tools028/pybuild/cmake/data/bin:$PATH
    ln -s /opt/cdxgen-src/bin/cdxgen.js /tmp/cdxgen && ln -s /opt/cdxgen-src/bin/cdxgen.js /tmp/cbom
    '"$run"' --spec-version 1.7 --no-progress "$@" -o "/out/'"$name"'.json" /app' sh "$@" > "$HERE/work/scan/$name.log" 2>&1
  echo "$name: exit $?" >> "$HERE/work/scan/exits.txt"
}
theia() { docker run --rm --network none -v "$1:/scan:ro" "$THEIA" dir /scan > "$HERE/cboms/$2" 2> "$HERE/work/scan/$2.log"; }

# cboms/python-sonar.json and .txt come from sonar-scan.sh and stay.
mkdir -p cboms && find cboms -type f ! -name 'python-sonar.*' -delete
rm -rf work/scan "$SRC" && mkdir -p work/scan "$SRC"
# The manifest of the vendored variant: the same crate, the feature in Cargo.toml.
mkdir -p "$HERE/work/rust-vendored" && cp -R "$HERE/cases/rust/." "$HERE/work/rust-vendored/"
sed -i.orig 's/^oqs = "0.11.0"$/oqs = { version = "0.11.0", features = ["vendored"] }/' "$HERE/work/rust-vendored/Cargo.toml"
cmp -s "$HERE/work/rust-vendored/Cargo.toml" "$HERE/work/rust-vendored/Cargo.toml.orig" && { echo "the vendored variant changed nothing"; exit 1; }
rm "$HERE/work/rust-vendored/Cargo.toml.orig"

for version in release master; do
  v=13.9.0
  [ "$version" = master ] && v=$SOURCE
  scan "$version" cdxgen "$HERE/cases" "cases-$v" --include-crypto
  scan "$version" cbom "$HERE/cases/rust" "rust-cbom-$v" -t rust
  scan "$version" cbom "$HERE/cases/python" "python-cbom-$v" -t python
  scan "$version" cbom "$HERE/work/rust-vendored" "rust-vendored-cbom-$v" -t rust
  scan "$version" cbom "$HERE/controls/rust" "controls-rust-cbom-$v" -t rust
  scan "$version" cbom "$HERE/controls/python" "controls-python-cbom-$v" -t python
  for id in A B C D E; do
    [ -f "$HERE/work/bins/$id/r001" ] || { echo "no work/bins/$id/r001: run build.sh first"; exit 1; }
    scan "$version" cdxgen "$HERE/work/bins/$id" "bin-$id-$v" -t binary --include-crypto
  done
done
theia "$HERE/cases" cases-theia.json
rm -f cboms/*.atom cboms/*.slices.json cboms/*openapi*.json
for f in cboms/*.json; do printf '%s %s components\n' "$f" "$(jq '.components | length' "$f" 2>/dev/null)"; done
