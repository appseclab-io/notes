#!/bin/sh
# Lab 023, every step. Needs Docker; the image build needs the network
# (Ubuntu packages, Rust crates), the runs do not: every container runs with
# --network none and captures on its own loopback interface.
#
#   sh run.sh            build, run everything, score; results in results/
#   sh run.sh score      score the captures already in work/
set -eu
cd "$(dirname "$0")"
IMG=lab023
mkdir -p work results

if [ "${1:-}" != "score" ]; then
  docker build -t $IMG . >/dev/null
  docker run --rm --network none --cap-add NET_RAW --cap-add NET_ADMIN \
    -v "$PWD/scripts:/lab/scripts:ro" -v "$PWD/analysis:/lab/analysis:ro" -v "$PWD/work:/lab/work" \
    $IMG sh -c '
      set -e
      cd /tmp
      sh /lab/scripts/versions.sh > /lab/work/versions.txt
      sh /lab/scripts/pki.sh /lab/pki >/dev/null
      python3 -I /lab/scripts/pairs.py /lab/work/pairs --count 32
      python3 -I /lab/scripts/edges.py /lab/work/edges
      python3 -I /lab/scripts/grid.py /lab/work/grid --only count --workers 4
      python3 -I /lab/scripts/grid.py /lab/work/grid --only time --workers 16
      python3 -I /lab/scripts/grid.py /lab/work/grid-forms --only forms --workers 4
    '
fi

docker run --rm --network none -v "$PWD/analysis:/lab/analysis:ro" -v "$PWD/work:/lab/work" \
  -v "$PWD/results:/lab/results" $IMG sh -c '
    set -e
    cd /tmp
    cp /lab/work/versions.txt /lab/results/versions.txt
    python3 -I /lab/analysis/rule_check.py
    python3 -I /lab/analysis/keyform_check.py
    python3 -I /lab/analysis/score_pairs.py /lab/work/pairs /lab/results/pairs.json
    python3 -I /lab/analysis/score_edges.py /lab/work/edges /lab/results/edges.json
    python3 -I /lab/analysis/score_grid.py /lab/work/grid /lab/results/grid
    python3 -I /lab/analysis/check_truth.py /lab/work/grid /lab/results/grid/check_truth.json
    python3 -I /lab/analysis/score_grid.py /lab/work/grid-forms /lab/results/grid-forms
    python3 -I /lab/analysis/check_truth.py /lab/work/grid-forms /lab/results/grid-forms/check_truth.json
    python3 -I /lab/analysis/tables.py /lab/results
  '
