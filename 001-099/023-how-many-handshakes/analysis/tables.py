#!/usr/bin/env python3
"""The tables of the README, from the scored results.

    python3 -I tables.py RESULTS_DIR      (writes RESULTS_DIR/tables.md)

The expected counts come from the rule of the README. In the count tables,
the phases that miss are min(K, max(0, (n-1)s - (n-2)K)). In the time tables,
the expectation is computed by score_grid.py from the spacing the capture
shows, for windows of fixed length with a uniform phase.
"""
import csv
import json
import os
import statistics
import sys
from collections import defaultdict
from fractions import Fraction


def count_miss(n, s, k):
    if n < 2:
        return k
    return min(k, max(0, (n - 1) * s - (n - 2) * k))


def main(res):
    lines = []
    w = lines.append
    rows = list(csv.DictReader(open(os.path.join(res, "grid", "cells.csv"))))
    for r in rows:
        for b in ("detector", "detector_bytes", "whole_share", "truth", "bg", "endpoint_reuses"):
            r[b] = r[b] == "True"
        r["n"] = int(r["n"])
    summ = json.load(open(os.path.join(res, "grid", "summary.json")))

    two_up = [r for r in rows if r["n"] >= 2]
    w("## Grid: the detector against the oracle\n")
    w(f"{summ['runs']} runs, {summ['cells']} cells (run x n), {len(two_up)} of them with n >= 2. The cells of a "
      f"run are nested: the cell for n is the first n probes of that run, so the cells are not independent "
      f"samples. The cells with n = 1 are left out of the counts below: one share has nothing to compare. The two "
      f"readers of the capture agreed on {summ['methods_agree']} of {summ['runs']} runs. Runs set aside for a "
      f"problem: {summ['problem_count']}. The detector compares the key each part stands for (keyform.py); the "
      f"oracle of these runs writes every key the one way X25519 writes it, so comparing bytes gives the same "
      f"answer here (second row). The forms control below is where they differ.\n")
    w("| | truth: reuse among the n | truth: no reuse among the n |")
    w("| --- | ---: | ---: |")
    for who, key in (("detector (part by part, by key)", "detector"),
                     ("part by part, by bytes", "detector_bytes"),
                     ("whole key_exchange compared", "whole_share")):
        a = sum(1 for r in two_up if r[key] and r["truth"])
        b = sum(1 for r in two_up if r[key] and not r["truth"])
        c = sum(1 for r in two_up if not r[key] and r["truth"])
        d = sum(1 for r in two_up if not r[key] and not r["truth"])
        w(f"| {who}: reuse | {a} | {b} |")
        w(f"| {who}: no reuse | {c} | {d} |")
    w("")
    hyb = [r for r in two_up if r["group"] == "x25519mlkem768" and r["truth"]]
    for side in ("server", "client"):
        sel = [r for r in hyb if r["side"] == side]
        w(f"- X25519MLKEM768, {side} side, cells with reuse among the n: {len(sel)}; part by part saw "
          f"{sum(r['detector'] for r in sel)}, whole values saw {sum(r['whole_share'] for r in sel)}.")
    w("")

    cnt = [r for r in two_up if r["family"] == "count"]
    rule_ok = sum(1 for r in cnt if (r["rule"] == "True") == r["truth"])
    w(f"Count family: in {rule_ok} of {len(cnt)} cells, the windows the rule gives for the planned schedule "
      "are the keys the oracle logged. The oracle and the rule use the same arithmetic, so this checks that the "
      "oracle chose one key per handshake and made no other choice. The independent check is the wire (below).\n")
    w("## Count family: runs in which n probes saw the reuse\n")
    w("Each cell is runs that saw it / runs, both sides and both groups pooled: 4 runs for each of the K "
      "phases. `=` marks a cell equal to what the formula of the README gives, "
      "runs x (K - missed phases) / K.\n")
    agg = defaultdict(lambda: [0, 0])
    for r in rows:
        if r["family"] != "count":
            continue
        a = agg[(int(r["k"]), int(r["m"]), r["n"])]
        a[0] += r["detector"]
        a[1] += 1
    for m in (0, 1, 3, 7):
        s = m + 1
        w(f"### {m} other handshakes between two probes (probes {s} apart in the endpoint's count)\n")
        w("| K | " + " | ".join(f"n={n}" for n in range(1, 9)) + " |")
        w("| --- |" + " ---: |" * 8)
        for k in (1, 2, 3, 4, 6, 8, 16, 0):
            cells = []
            for n in range(1, 9):
                det, tot = agg[(k, m, n)]
                if k == 0:
                    exp_det = Fraction(tot if n >= 2 else 0)
                elif k == 1:
                    exp_det = Fraction(0)
                else:
                    exp_det = Fraction(tot * (k - count_miss(n, s, k)), k)
                cells.append(f"{det}/{tot}{' =' if det == exp_det else ' !'}")
            w(f"| {'never' if k == 0 else k} | " + " | ".join(cells) + " |")
        w("")

    tim = [r for r in rows if r["family"] == "time"]
    ct = os.path.join(res, "grid", "check_truth.json")
    if os.path.exists(ct):
        c = json.load(open(ct))
        lw, sp = c["log_against_wire"], c["spacing_minus_planned_D"]["all"]
        ab = c["spacing_minus_planned_D"].get("all_absolute")
        w(f"The oracle's log against the wire: the X25519 key it logged for a probe is the one in the capture "
          f"for {lw['matched']} of {lw['probes']} probes.\n")
        if sp and ab:
            w(f"Spacing of the time probes on the capture's clock against the planned D, over {sp['gaps']} gaps: "
              f"off by at most {ab['p95_ms']} ms in 95% of the gaps and {ab['p99_ms']} ms in 99%, at most "
              f"{ab['max_ms']} ms; signed, from {sp['min_ms']} ms (a gap shorter than D) to {sp['max_ms']} ms "
              f"(longer), median {sp['median_ms']} ms.\n")
    w("## Time family: runs in which n probes saw the reuse\n")
    w("Pooled over both sides, T = 500 and 2000 ms and 8 phases: 32 runs per cell. D is the planned "
      "spacing; the last column is the median spacing the capture shows, over T. In brackets, for epoch, "
      "the runs the rule expects to see it, computed from the spacing the capture shows and a uniform "
      "phase. ttl has no bracket: when its key is born depends on the other handshakes.\n")
    for kind in ("epoch", "ttl"):
        for bg in (False, True):
            w(f"### {kind}, {'other handshakes every T/10' if bg else 'no other handshakes after the first'}\n")
            w("| D/T | " + " | ".join(f"n={n}" for n in range(2, 9)) + " | measured D/T |")
            w("| --- |" + " ---: |" * 8)
            for ratio in ("1/8", "1/4", "3/8", "1/2", "5/8", "3/4", "1/1", "3/2"):
                cells = []
                for n in range(2, 9):
                    sel = [r for r in tim if r["kind"] == kind and r["bg"] == bg and r["ratio"] == ratio and r["n"] == n]
                    det = sum(r["detector"] for r in sel)
                    exp = sum(float(r["p_detect"]) for r in sel) if kind == "epoch" else 0
                    cells.append(f"{det}/{len(sel)}" + (f" [{exp:.0f}]" if kind == "epoch" else ""))
                full = [r for r in tim if r["kind"] == kind and r["bg"] == bg and r["ratio"] == ratio and r["n"] == 8]
                md = statistics.median(float(r["span_ms"]) / 7 / float(r["t_ms"]) for r in full) if full else float("nan")
                w(f"| {ratio} | " + " | ".join(cells) + f" | {md:.3f} |")
            w("")

    # The answer: the guaranteed region and what fell outside it
    w("## The rule against the measurements\n")
    sure = [r for r in rows if r["n"] >= 3 and r["family"] == "count" and int(r["k"]) >= 2
            and (r["n"] - 1) * (int(r["m"]) + 1) <= (r["n"] - 2) * int(r["k"])]
    w(f"- Count family, cells where (n-1)s <= (n-2)K: {len(sure)}, detected {sum(r['detector'] for r in sure)}.")
    sure_t = [r for r in tim if r["n"] >= 3 and float(r["triple_ms"]) <= float(r["t_ms"])]
    w(f"- Time family, cells where three consecutive probes fell within T on the capture's clock: {len(sure_t)}, "
      f"detected {sum(r['detector'] for r in sure_t)}.")
    out_t = [r for r in tim if r["n"] >= 3 and float(r["triple_ms"]) > float(r["t_ms"])]
    w(f"- Time family, cells with n >= 3 where no three did: {len(out_t)}, detected {sum(r['detector'] for r in out_t)}.")
    ep = [r for r in tim if r["kind"] == "epoch" and r["n"] >= 2]
    w(f"- Epoch runs, n >= 2: detected {sum(r['detector'] for r in ep)} of {len(ep)} cells; the rule, from the "
      f"measured spacing, expects {sum(float(r['p_detect']) for r in ep):.1f}.")
    for n in (2, 3):
        sel = [r for r in rows if r["n"] == n and r["endpoint_reuses"]]
        w(f"- {'Two' if n == 2 else 'Three'} probes, any rule that reuses: {len(sel)} cells, "
          f"detected {sum(r['detector'] for r in sel)}.")
    ctrl = [r for r in rows if r["family"] == "count" and int(r["k"]) == 1]
    w(f"- Control (a new key every handshake): {len(ctrl)} cells, reuse reported in {sum(r['detector'] for r in ctrl)}.")
    w("")

    fp = os.path.join(res, "grid-forms", "cells.csv")
    if os.path.exists(fp):
        fr = list(csv.DictReader(open(fp)))
        for r in fr:
            for b in ("detector", "detector_bytes", "whole_share", "truth"):
                r[b] = r[b] == "True"
            r["n"] = int(r["n"])
        fs = json.load(open(os.path.join(res, "grid-forms", "summary.json")))
        f2 = [r for r in fr if r["n"] >= 2]
        w("## Forms control: one key, other bytes\n")
        w(f"{fs['runs']} runs of the count family (K = 1, 2, 4 and never; M = 0 and 1; every phase), with the oracle "
          f"writing its X25519 key in a different one of 16 forms at each handshake. {len(f2)} cells with n >= 2; "
          f"readers agreed on {fs['methods_agree']} of {fs['runs']} runs; set aside {fs['problem_count']}.\n")
        w("| side, group | cells with reuse among the n | by key | by bytes | whole values | cells without | reported by key |")
        w("| --- | ---: | ---: | ---: | ---: | ---: | ---: |")
        for side in ("server", "client"):
            for group in ("x25519", "x25519mlkem768"):
                sel = [r for r in f2 if r["side"] == side and r["group"] == group]
                t = [r for r in sel if r["truth"]]
                nt = [r for r in sel if not r["truth"]]
                w(f"| {side}, {group} | {len(t)} | {sum(r['detector'] for r in t)} | "
                  f"{sum(r['detector_bytes'] for r in t)} | {sum(r['whole_share'] for r in t)} | {len(nt)} | "
                  f"{sum(r['detector'] for r in nt)} |")
        w("")
        cf = os.path.join(res, "grid-forms", "check_truth.json")
        if os.path.exists(cf):
            lw = json.load(open(cf))["log_against_wire"]
            w(f"The form the oracle logged for a probe is the one in the capture for {lw['matched']} of "
              f"{lw['probes']} probes.\n")
    with open(os.path.join(res, "tables.md"), "w") as f:
        f.write("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main(sys.argv[1])
