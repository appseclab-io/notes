## Grid: the detector against the oracle

1680 runs, 13440 cells (run x n), 11760 of them with n >= 2. The cells of a run are nested: the cell for n is the first n probes of that run, so the cells are not independent samples. The cells with n = 1 are left out of the counts below: one share has nothing to compare. The two readers of the capture agreed on 1680 of 1680 runs. Runs set aside for a problem: 0. The detector compares the key each part stands for (keyform.py); the oracle of these runs writes every key the one way X25519 writes it, so comparing bytes gives the same answer here (second row). The forms control below is where they differ.

| | truth: reuse among the n | truth: no reuse among the n |
| --- | ---: | ---: |
| detector (part by part, by key): reuse | 8607 | 0 |
| detector (part by part, by key): no reuse | 0 | 3153 |
| part by part, by bytes: reuse | 8607 | 0 |
| part by part, by bytes: no reuse | 0 | 3153 |
| whole key_exchange compared: reuse | 5159 | 0 |
| whole key_exchange compared: no reuse | 3448 | 3153 |

- X25519MLKEM768, server side, cells with reuse among the n: 3448; part by part saw 3448, whole values saw 0.
- X25519MLKEM768, client side, cells with reuse among the n: 3473; part by part saw 3473, whole values saw 3473.

Count family: in 4592 of 4592 cells, the windows the rule gives for the planned schedule are the keys the oracle logged. The oracle and the rule use the same arithmetic, so this checks that the oracle chose one key per handshake and made no other choice. The independent check is the wire (below).

## Count family: runs in which n probes saw the reuse

Each cell is runs that saw it / runs, both sides and both groups pooled: 4 runs for each of the K phases. `=` marks a cell equal to what the formula of the README gives, runs x (K - missed phases) / K.

### 0 other handshakes between two probes (probes 1 apart in the endpoint's count)

| K | n=1 | n=2 | n=3 | n=4 | n=5 | n=6 | n=7 | n=8 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 0/4 = | 0/4 = | 0/4 = | 0/4 = | 0/4 = | 0/4 = | 0/4 = | 0/4 = |
| 2 | 0/8 = | 4/8 = | 8/8 = | 8/8 = | 8/8 = | 8/8 = | 8/8 = | 8/8 = |
| 3 | 0/12 = | 8/12 = | 12/12 = | 12/12 = | 12/12 = | 12/12 = | 12/12 = | 12/12 = |
| 4 | 0/16 = | 12/16 = | 16/16 = | 16/16 = | 16/16 = | 16/16 = | 16/16 = | 16/16 = |
| 6 | 0/24 = | 20/24 = | 24/24 = | 24/24 = | 24/24 = | 24/24 = | 24/24 = | 24/24 = |
| 8 | 0/32 = | 28/32 = | 32/32 = | 32/32 = | 32/32 = | 32/32 = | 32/32 = | 32/32 = |
| 16 | 0/64 = | 60/64 = | 64/64 = | 64/64 = | 64/64 = | 64/64 = | 64/64 = | 64/64 = |
| never | 0/4 = | 4/4 = | 4/4 = | 4/4 = | 4/4 = | 4/4 = | 4/4 = | 4/4 = |

### 1 other handshakes between two probes (probes 2 apart in the endpoint's count)

| K | n=1 | n=2 | n=3 | n=4 | n=5 | n=6 | n=7 | n=8 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 0/4 = | 0/4 = | 0/4 = | 0/4 = | 0/4 = | 0/4 = | 0/4 = | 0/4 = |
| 2 | 0/8 = | 0/8 = | 0/8 = | 0/8 = | 0/8 = | 0/8 = | 0/8 = | 0/8 = |
| 3 | 0/12 = | 4/12 = | 8/12 = | 12/12 = | 12/12 = | 12/12 = | 12/12 = | 12/12 = |
| 4 | 0/16 = | 8/16 = | 16/16 = | 16/16 = | 16/16 = | 16/16 = | 16/16 = | 16/16 = |
| 6 | 0/24 = | 16/24 = | 24/24 = | 24/24 = | 24/24 = | 24/24 = | 24/24 = | 24/24 = |
| 8 | 0/32 = | 24/32 = | 32/32 = | 32/32 = | 32/32 = | 32/32 = | 32/32 = | 32/32 = |
| 16 | 0/64 = | 56/64 = | 64/64 = | 64/64 = | 64/64 = | 64/64 = | 64/64 = | 64/64 = |
| never | 0/4 = | 4/4 = | 4/4 = | 4/4 = | 4/4 = | 4/4 = | 4/4 = | 4/4 = |

### 3 other handshakes between two probes (probes 4 apart in the endpoint's count)

| K | n=1 | n=2 | n=3 | n=4 | n=5 | n=6 | n=7 | n=8 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 0/4 = | 0/4 = | 0/4 = | 0/4 = | 0/4 = | 0/4 = | 0/4 = | 0/4 = |
| 2 | 0/8 = | 0/8 = | 0/8 = | 0/8 = | 0/8 = | 0/8 = | 0/8 = | 0/8 = |
| 3 | 0/12 = | 0/12 = | 0/12 = | 0/12 = | 0/12 = | 0/12 = | 0/12 = | 0/12 = |
| 4 | 0/16 = | 0/16 = | 0/16 = | 0/16 = | 0/16 = | 0/16 = | 0/16 = | 0/16 = |
| 6 | 0/24 = | 8/24 = | 16/24 = | 24/24 = | 24/24 = | 24/24 = | 24/24 = | 24/24 = |
| 8 | 0/32 = | 16/32 = | 32/32 = | 32/32 = | 32/32 = | 32/32 = | 32/32 = | 32/32 = |
| 16 | 0/64 = | 48/64 = | 64/64 = | 64/64 = | 64/64 = | 64/64 = | 64/64 = | 64/64 = |
| never | 0/4 = | 4/4 = | 4/4 = | 4/4 = | 4/4 = | 4/4 = | 4/4 = | 4/4 = |

### 7 other handshakes between two probes (probes 8 apart in the endpoint's count)

| K | n=1 | n=2 | n=3 | n=4 | n=5 | n=6 | n=7 | n=8 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 0/4 = | 0/4 = | 0/4 = | 0/4 = | 0/4 = | 0/4 = | 0/4 = | 0/4 = |
| 2 | 0/8 = | 0/8 = | 0/8 = | 0/8 = | 0/8 = | 0/8 = | 0/8 = | 0/8 = |
| 3 | 0/12 = | 0/12 = | 0/12 = | 0/12 = | 0/12 = | 0/12 = | 0/12 = | 0/12 = |
| 4 | 0/16 = | 0/16 = | 0/16 = | 0/16 = | 0/16 = | 0/16 = | 0/16 = | 0/16 = |
| 6 | 0/24 = | 0/24 = | 0/24 = | 0/24 = | 0/24 = | 0/24 = | 0/24 = | 0/24 = |
| 8 | 0/32 = | 0/32 = | 0/32 = | 0/32 = | 0/32 = | 0/32 = | 0/32 = | 0/32 = |
| 16 | 0/64 = | 32/64 = | 64/64 = | 64/64 = | 64/64 = | 64/64 = | 64/64 = | 64/64 = |
| never | 0/4 = | 4/4 = | 4/4 = | 4/4 = | 4/4 = | 4/4 = | 4/4 = | 4/4 = |

The oracle's log against the wire: the X25519 key it logged for a probe is the one in the capture for 13440 of 13440 probes.

Spacing of the time probes on the capture's clock against the planned D, over 7168 gaps: off by at most 13.0 ms in 95% of the gaps and 68.14 ms in 99%, at most 244.13 ms; signed, from -244.13 ms (a gap shorter than D) to 186.49 ms (longer), median -0.03 ms.

## Time family: runs in which n probes saw the reuse

Pooled over both sides, T = 500 and 2000 ms and 8 phases: 32 runs per cell. D is the planned spacing; the last column is the median spacing the capture shows, over T. In brackets, for epoch, the runs the rule expects to see it, computed from the spacing the capture shows and a uniform phase. ttl has no bracket: when its key is born depends on the other handshakes.

### epoch, no other handshakes after the first

| D/T | n=2 | n=3 | n=4 | n=5 | n=6 | n=7 | n=8 | measured D/T |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1/8 | 32/32 [29] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 0.125 |
| 1/4 | 27/32 [24] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 0.250 |
| 3/8 | 20/32 [20] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 0.374 |
| 1/2 | 17/32 [16] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 0.500 |
| 5/8 | 21/32 [12] | 30/32 [24] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 0.625 |
| 3/4 | 8/32 [8] | 18/32 [16] | 25/32 [24] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 0.750 |
| 1/1 | 0/32 [0] | 0/32 [0] | 0/32 [0] | 0/32 [0] | 0/32 [0] | 0/32 [0] | 0/32 [0] | 1.000 |
| 3/2 | 0/32 [0] | 0/32 [0] | 0/32 [0] | 0/32 [0] | 0/32 [0] | 0/32 [0] | 0/32 [0] | 1.500 |

### epoch, other handshakes every T/10

| D/T | n=2 | n=3 | n=4 | n=5 | n=6 | n=7 | n=8 | measured D/T |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1/8 | 29/32 [28] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 0.125 |
| 1/4 | 25/32 [25] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 0.250 |
| 3/8 | 20/32 [20] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 0.375 |
| 1/2 | 18/32 [16] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 0.500 |
| 5/8 | 8/32 [12] | 24/32 [24] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 0.625 |
| 3/4 | 17/32 [8] | 20/32 [16] | 27/32 [24] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 32/32 [32] | 0.750 |
| 1/1 | 0/32 [0] | 0/32 [0] | 0/32 [0] | 0/32 [0] | 0/32 [0] | 0/32 [0] | 0/32 [0] | 1.000 |
| 3/2 | 0/32 [0] | 0/32 [0] | 0/32 [0] | 0/32 [0] | 0/32 [0] | 0/32 [0] | 0/32 [0] | 1.500 |

### ttl, no other handshakes after the first

| D/T | n=2 | n=3 | n=4 | n=5 | n=6 | n=7 | n=8 | measured D/T |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1/8 | 31/32 | 32/32 | 32/32 | 32/32 | 32/32 | 32/32 | 32/32 | 0.124 |
| 1/4 | 24/32 | 32/32 | 32/32 | 32/32 | 32/32 | 32/32 | 32/32 | 0.250 |
| 3/8 | 22/32 | 32/32 | 32/32 | 32/32 | 32/32 | 32/32 | 32/32 | 0.374 |
| 1/2 | 23/32 | 32/32 | 32/32 | 32/32 | 32/32 | 32/32 | 32/32 | 0.500 |
| 5/8 | 15/32 | 32/32 | 32/32 | 32/32 | 32/32 | 32/32 | 32/32 | 0.624 |
| 3/4 | 11/32 | 32/32 | 32/32 | 32/32 | 32/32 | 32/32 | 32/32 | 0.750 |
| 1/1 | 0/32 | 10/32 | 21/32 | 29/32 | 31/32 | 32/32 | 32/32 | 1.000 |
| 3/2 | 0/32 | 0/32 | 0/32 | 0/32 | 0/32 | 0/32 | 0/32 | 1.500 |

### ttl, other handshakes every T/10

| D/T | n=2 | n=3 | n=4 | n=5 | n=6 | n=7 | n=8 | measured D/T |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1/8 | 29/32 | 32/32 | 32/32 | 32/32 | 32/32 | 32/32 | 32/32 | 0.125 |
| 1/4 | 25/32 | 32/32 | 32/32 | 32/32 | 32/32 | 32/32 | 32/32 | 0.250 |
| 3/8 | 22/32 | 32/32 | 32/32 | 32/32 | 32/32 | 32/32 | 32/32 | 0.375 |
| 1/2 | 17/32 | 32/32 | 32/32 | 32/32 | 32/32 | 32/32 | 32/32 | 0.500 |
| 5/8 | 15/32 | 31/32 | 32/32 | 32/32 | 32/32 | 32/32 | 32/32 | 0.625 |
| 3/4 | 13/32 | 21/32 | 30/32 | 32/32 | 32/32 | 32/32 | 32/32 | 0.750 |
| 1/1 | 2/32 | 2/32 | 5/32 | 6/32 | 8/32 | 11/32 | 11/32 | 1.000 |
| 3/2 | 0/32 | 0/32 | 0/32 | 0/32 | 0/32 | 0/32 | 0/32 | 1.500 |

## The rule against the measurements

- Count family, cells where (n-1)s <= (n-2)K: 2892, detected 2892.
- Time family, cells where three consecutive probes fell within T on the capture's clock: 2991, detected 2991.
- Time family, cells with n >= 3 where no three did: 3153, detected 1753.
- Epoch runs, n >= 2: detected 2498 of 3584 cells; the rule, from the measured spacing, expects 2464.8.
- Two probes, any rule that reuses: 1664 cells, detected 851.
- Three probes, any rule that reuses: 1664 cells, detected 1224.
- Control (a new key every handshake): 128 cells, reuse reported in 0.

## Forms control: one key, other bytes

64 runs of the count family (K = 1, 2, 4 and never; M = 0 and 1; every phase), with the oracle writing its X25519 key in a different one of 16 forms at each handshake. 448 cells with n >= 2; readers agreed on 64 of 64 runs; set aside 0.

| side, group | cells with reuse among the n | by key | by bytes | whole values | cells without | reported by key |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| server, x25519 | 80 | 80 | 0 | 0 | 32 | 0 |
| server, x25519mlkem768 | 80 | 80 | 0 | 0 | 32 | 0 |
| client, x25519 | 80 | 80 | 0 | 0 | 32 | 0 |
| client, x25519mlkem768 | 80 | 80 | 80 | 0 | 32 | 0 |

The form the oracle logged for a probe is the one in the capture for 512 of 512 probes.

