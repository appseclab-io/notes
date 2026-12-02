#!/usr/bin/env python3
"""Check the sampling rule of the README against brute force.

    python3 -I rule_check.py

1. Windows of K handshakes. n probes D apart in the endpoint's count, every
   phase 0..K-1: the probes miss the reuse when all n fall in different
   windows. The README says the number of phases that miss is
   min(K, max(0, (n-1)D - (n-2)K)). Checked for K <= 19, D <= 24, n <= 9.
2. Windows of time with a fixed length T (epoch). The continuous rule
   P(miss) = min(1, max(0, ((n-1)D - (n-2)T)/T)) against the exact probability
   over a uniform phase that score_grid.py computes from probe times
   (epoch_p_detect), for n <= 9 evenly spaced probes and D from T/48 to 2T in
   steps of T/48 (the second review checked both by brute force as well).
3. Windows that start at the first handshake after the last one expired
   (ttl). Random other handshakes, three probes with the first and the third
   at most T apart: two of the three must share a key. 200,000 random trials.

Exits 1 on the first mismatch.
"""
import os
import random
import sys


def missed_phases(k, d, n):
    return sum(1 for p in range(k) if len({(p + i * d) // k for i in range(n)}) == n)


def rule(k, d, n):
    if n < 2:
        return k
    return min(k, max(0, (n - 1) * d - (n - 2) * k))


def ttl_keys(times, t):
    """Key generation used at each time, for a key that lives t from its first use."""
    out, created, gen = [], None, -1
    for x in times:
        if created is None or x - created >= t:
            created, gen = x, gen + 1
        out.append(gen)
    return out


def main():
    checked = 0
    for k in range(1, 20):
        for d in range(1, 25):
            for n in range(1, 10):
                got, want = missed_phases(k, d, n), rule(k, d, n)
                checked += 1
                if got != want:
                    print(f"mismatch K={k} D={d} n={n}: brute force {got}, rule {want}")
                    sys.exit(1)
    print(f"windows of K handshakes: {checked} cases (K<=19, D<=24, n<=9), 0 mismatches")

    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from score_grid import epoch_p_detect
    cases = 0
    for n in range(2, 10):
        for j in range(1, 97):
            d = j / 48
            want = min(1.0, max(0.0, ((n - 1) * d - (n - 2)) / 1))
            got = 1 - epoch_p_detect([i * d for i in range(n)], 1.0)
            cases += 1
            if abs(got - want) > 1e-9:
                print(f"epoch mismatch n={n} D/T={d}: exact {got}, rule {want}")
                sys.exit(1)
    print(f"windows of fixed length: {cases} cases (n<=9, D/T from 1/48 to 2), 0 mismatches")

    rng = random.Random(23)
    trials = 200_000
    for _ in range(trials):
        t = rng.uniform(0.1, 10)
        span = rng.uniform(0, t)
        a = rng.uniform(0, 3 * t)
        probes = sorted([a, a + span, a + rng.uniform(0, span)])
        other = [rng.uniform(0, 4 * t) for _ in range(rng.randrange(0, 40))]
        times = sorted([(x, "o") for x in other] + [(x, "p") for x in probes])
        keys = ttl_keys([x for x, _ in times], t)
        seen = [g for (x, tag), g in zip(times, keys) if tag == "p"]
        if len(set(seen)) == 3:
            print(f"ttl mismatch: T={t} probes={probes} others={sorted(other)}")
            sys.exit(1)
    print(f"ttl windows: {trials} random trials, three probes within T always shared a key")


if __name__ == "__main__":
    main()
