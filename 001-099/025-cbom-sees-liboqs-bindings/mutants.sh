#!/bin/sh
# Plants mutations in programs and runs, so mutants.mjs can show the oracle catches
# each one. The mutated programs and the records live in work/mutants/; nothing in
# cases/ changes. In the cdxgen image with the network off, after build.sh A and
# run-cases.sh A.
#
#   M1  r026 (const, ML-KEM-768): the constant set to MlKem512; rebuilt
#   M5  r103 (beside, runs ML-KEM-512): runs MlKem768 instead; rebuilt
#   M2  r066 (env-other, ML-DSA-87): run without SIG_ALGORITHM, so it runs the
#       default written in the code, ML-DSA-65
#   M8  p044 (parts, ML-KEM-768): "ML-KEM-" + str(1024)
#   M9  p072 (enabled, ML-DSA-65, makes nothing): replaced by p005, which signs
#       with ML-DSA-65
#   M10 p001 (literal, ML-KEM-512) run with OQS_INSTALL_PATH at liboqs 0.13.0
#
# M3, M4, M6, M7, M11 and M12 change no program: mutants.mjs edits what was recorded.
#   TOOLS=/path/to/031/tools TOOLS028=/path/to/028/tools sh mutants.sh
set -u
IMG=ghcr.io/cdxgen/cdxgen:v13.9.0-arm64
HERE=$(pwd)
TOOLS=${TOOLS:?set TOOLS to the folder with cargo-home/ and liboqs-0.13.0/}
TOOLS028=${TOOLS028:?set TOOLS028 to the tools folder of an earlier lab}
M=$HERE/work/mutants
[ -f "$HERE/work/builds/A/target/release/r001" ] || { echo "run build.sh A first"; exit 1; }
rm -rf "$M" && mkdir -p "$M"

# M1 and M5: a copy of the Rust cases with two programs changed, built as build A is
# (default features, no system liboqs) in the container's own /target, as build.sh
# does; the two programs are copied to work/mutants/target/release/.
cp -p -R "$HERE/cases/rust" "$M/rust"
sed -i.orig 's/Algorithm = Algorithm::MlKem768;/Algorithm = Algorithm::MlKem512;/' "$M/rust/src/bin/r026.rs"
sed -i.orig 's/Kem::new(Algorithm::MlKem512)/Kem::new(Algorithm::MlKem768)/' "$M/rust/src/bin/r103.rs"
for f in r026 r103; do
  cmp -s "$M/rust/src/bin/$f.rs" "$M/rust/src/bin/$f.rs.orig" && { echo "the mutation of $f changed nothing"; exit 1; }
  rm "$M/rust/src/bin/$f.rs.orig"
done
docker run --rm --network none -u 0 -v "$M/rust:/src:ro" -v "$M:/work" -v "$TOOLS:/tools:ro" -v "$TOOLS028:/tools028:ro" \
  -e CARGO_HOME=/cargo-home -e LIBCLANG_PATH=/usr/lib -e CARGO_TARGET_DIR=/target \
  -e PATH=/tools028/pybuild/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin -e PYTHONPATH=/tools028/pybuild \
  -w /src --entrypoint sh "$IMG" -c '
  cp -R /tools/cargo-home /cargo-home
  cargo build --offline --locked --release --bin r026 --bin r103 > /work/build.log 2>&1
  code=$?
  mkdir -p /work/target/release && cp /target/release/r026 /target/release/r103 /work/target/release/
  echo "M1, M5: cargo exit $code, compiled: $(grep -c "^ *Compiling" /work/build.log) crates"'
docker run --rm --network none -u 0 -v "$HERE:/lab:ro" -v "$M/target/release:/bins:ro" -v "$M:/runs" \
  --entrypoint node "$IMG" /lab/run-cases.mjs --variant A --lang rust --dir /bins --out /runs/M1-M5.jsonl --only r026,r103

# M2: build A's program, without the variable the run sets.
docker run --rm --network none -u 0 -v "$HERE:/lab:ro" -v "$HERE/work/builds/A/target/release:/bins:ro" -v "$M:/runs" \
  --entrypoint node "$IMG" /lab/run-cases.mjs --variant A --lang rust --dir /bins --out /runs/M2.jsonl --only r066 --unset SIG_ALGORITHM

# M8 and M9: a copy of the Python cases with two programs changed.
cp -p -R "$HERE/cases/python" "$M/python"
sed -i.orig 's/str(768)/str(1024)/' "$M/python/p044.py"
cmp -s "$M/python/p044.py" "$M/python/p044.py.orig" && { echo "the mutation of p044 changed nothing"; exit 1; }
rm "$M/python/p044.py.orig"
cp "$M/python/p005.py" "$M/python/p072.py"
pyrun() {
  out=$1 install=$2 only=$3 dir=$4
  docker run --rm --network none -u 0 -v "$HERE:/lab:ro" -v "$M:/mut:ro" -v "$TOOLS:/tools:ro" -v "$TOOLS028:/tools028:ro" -v "$M:/runs" \
    -e PYTHONPATH=/tools028/pyoqs -e PYTHONDONTWRITEBYTECODE=1 -e HOME=/tmp/home -e OQS_INSTALL_PATH="$install" \
    --entrypoint node "$IMG" /lab/run-cases.mjs --variant P1 --lang python --dir "$dir" --out "/runs/$out.jsonl" --only "$only"
}
pyrun M8-M9 /tools028/liboqs p044,p072 /mut/python
# M10: the program as it is, with the wrong liboqs.
pyrun M10 /tools/liboqs-0.13.0 p001 /lab/cases/python
