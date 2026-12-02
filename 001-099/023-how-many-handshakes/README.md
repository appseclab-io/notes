# Lab 023: How many handshakes?

A reader asked this on the post about note 015. [Riaan Gouws](https://www.linkedin.com/in/riaangouws/) read section 4.3.8 of RFC 9846, TLS 1.3. Clients and servers must not reuse a key share across connections. A peer that receives a reused share must accept it, because RFC 8446 allowed reuse. So a reused share never fails a handshake. It can only be found by comparing the keys behind shares from different handshakes. He asked: **does the proposal say how many handshakes a scope check should sample?**

The proposal is [issue 66](https://github.com/OWASP/quantum-security-project/issues/66) of the OWASP Quantum Security project (QS04). In item 5 of How to Prevent, each key's record carries its scope, meaning how long the value lives. Where a key-agreement share crosses the wire, the item says scope can be checked from outside. It does not say how many handshakes to compare. This lab measures that number.

It has three parts:

- **An oracle.** rustls with its key exchange replaced by one that reuses its share by a known rule: every K handshakes, at fixed boundaries every T milliseconds, or for T milliseconds from first use. The oracle logs which key each handshake used. In a control it also writes its one key as different bytes at each handshake. An observer captures only some of its handshakes and must find the reuse from the wire. The grid runs every rule, phase and spacing, on the server side and the client side, for X25519 and X25519MLKEM768.
- **Ten TLS 1.3 stacks**, nine from the packages of Ubuntu 26.04.1 and rustls from crates.io, every one as a server against every one as a client, with default settings.
- **The edge cases**: a HelloRetryRequest, resumption with a PSK in its two modes (one with a fresh share, one with none), and whether each stack accepts a share it has already seen.

Everything runs on the loopback interface of containers made from one image, with the network off.

## The answer

**Three handshakes, with the first and the third no further apart than the shortest reuse the check means to rule out, compared by the key each share stands for.** Two are never enough. Neither is any number spaced as far apart as the window. Three are enough for an endpoint that holds one key at a time. One with several keys in use at once needs more handshakes than keys.

- In the grid, the detector agreed with the oracle's log in all 11,760 cells with two or more probes: 8,607 with reuse, 3,153 without, no error either way. A cell is the first n probes of a run, for n from 2 to 8, so the cells of one run are nested, not independent.
- Every cell inside the rule's guarantee caught the reuse: 2,892 of 2,892 counted in handshakes, and 2,991 of 2,991 counted in time where three consecutive probes fell within one window on the capture's clock.
- Two probes can always miss, at any spacing. In the grid they caught it in 851 of 1,664 runs that reuse. That figure is set by the spacings the grid chose, some of them where a catch is impossible, and is not a rate to expect.
- Probes a window and a half apart never caught it, at any n up to 8.
- Comparing whole key_exchange values missed every server-side reuse in X25519MLKEM768, 3,448 cells of 3,448. A server's ML-KEM ciphertext is new in every handshake, so only its X25519 part repeats. The check must compare part by part.
- Comparing bytes is not enough either. One X25519 key can be written as 16 byte strings that give every peer the same shared secret. With the oracle writing its key a different way at each handshake, comparing bytes missed 240 of 320 cells with reuse, and comparing keys caught all 320. The review of lab 024 found this gap.
- An endpoint that changes its key every K handshakes, and serves K − 1 or more other connections between every two consecutive probes, was never caught at any n. From outside, a clean result bounds reuse in time only.
- None of the ten stacks reused a key across connections in 3,200 handshakes, compared by key or by bytes. Every stack that could negotiate the group finished the handshake when the oracle repeated its share, as RFC 9846, section 4.3.8 requires.

## Why three, and when three is not enough

An endpoint that reuses its share keeps one key for a window and then makes a new one. The window can be a number of handshakes (every K) or a length of time (T). An observer sees n of the endpoint's handshakes and compares their shares. It sees reuse when two of the n fall in one window.

**One handshake** shows one share. Nothing can be compared.

**Two handshakes** can fall on both sides of a key change. With windows of T and two handshakes D apart, the pair straddles a change with probability min(1, D/T), which is never zero. Two handshakes can find reuse. They can never rule it out.

**Three handshakes inside one window** always catch it. If the first and the third are no more than one window apart, at most one key change falls between them, so two of the three share a key.

**This holds for one key at a time.** An address served by several machines or workers, each with a key of its own, can show W different keys inside one window, and then W handshakes can all differ. The check needs more handshakes than keys in use. The grid ran no such endpoint.

In general, with n handshakes D apart and windows of fixed length T with a uniform phase, all n fall in different windows with probability

    P(miss) = min(1, max(0, ((n − 1)·D − (n − 2)·T) / T))

A miss is impossible when (n − 1)·D ≤ (n − 2)·T. The same count holds for windows of K handshakes, with D counted in the endpoint's handshakes from one probe to the next: min(K, max(0, (n − 1)·D − (n − 2)·K)) of the K phases miss it. For a key that lives T from its first use, three probes within T always catch it too: the next key is born after the first probe, so it lives past the third. `analysis/rule_check.py` checks the count form against brute force for K up to 19, D up to 24 and n up to 9 (4,104 cases), the fixed-length form against the exact probability over a uniform phase for D from T/48 to 2T and n up to 9 (768 cases), and the ttl case on 200,000 random schedules with T from 0.1 to 10. No mismatch.

Two things follow, and the grid measures both:

- **More probes do not buy shorter windows.** With probes D apart, n probes rule out windows of (n − 1)·D/(n − 2) and longer: 2D for three, 1.17·D for eight, never below D. To rule out a shorter window, the probes must be closer together.
- **An outside observer cannot bound a window counted in handshakes.** D is counted in the endpoint's handshakes, and the observer does not see the ones in between. When the endpoint serves K − 1 or more other connections between every two consecutive probes, the probes are K or more apart in its count, and a key that changes every K handshakes is never seen twice, however many probes are taken. The observer can bound a window in time only.

## What is in the folder

| File | What it is |
| --- | --- |
| `Dockerfile` | The image: Ubuntu 26.04.1 pinned by digest, nine stacks from its packages, tshark and tcpdump, and the small programs of `stacks/` built inside it (rustls and its crates from crates.io) |
| `stacks/rust/` | rustls 0.23.46 as a stack, and the oracle (`--oracle`, `--rule`, `--forms`): one key-exchange group whose X25519 key follows a known rule, with a log of the key each handshake used |
| `stacks/go/`, `stacks/java/`, `stacks/erlang/`, `stacks/c/` | Go, Java, Erlang, wolfSSL and Mbed TLS as a server and a client that make N connections one after another. OpenSSL, GnuTLS, Botan and NSS run through their own command-line tools |
| `stacks/botan/tls13.txt` | Botan's policy: TLS 1.3 only |
| `scripts/pki.sh` | A test CA and a server certificate for `lab.test`, made in the container and not kept |
| `scripts/lab.py` | How each stack is started, and the capture |
| `scripts/grid.py` | The oracle grid: 656 runs counted in handshakes, 1,024 runs counted in time, and 64 runs of the forms control |
| `scripts/pairs.py` | Every stack as a server against every stack as a client: 100 pairs, 32 connections each |
| `scripts/edges.py` | HelloRetryRequest, resumption with a PSK in both modes, and whether a stack accepts a share it has seen |
| `analysis/shares_pcap.py` | Reader B: our own reader of the capture, from the TCP stream to the key_share extension |
| `analysis/shares_tshark.py` | Reader A: the same fields through tshark 4.6.4 |
| `analysis/groups.json` | The 63 named groups of the IANA registry with the layout of each share, from the `lab-standards` skill |
| `analysis/detect.py` | The detector: splits each share into its parts and reports a key seen in two connections |
| `analysis/keyform.py` | The key a part stands for: X25519 and X448 with the cofactor cleared, the NIST curves by x, ML-KEM keys reduced modulo q |
| `analysis/keyform_check.py` | `keyform.py` against arithmetic of its own and the test vectors of RFC 7748 |
| `analysis/score_grid.py`, `check_truth.py`, `score_pairs.py`, `score_edges.py`, `tables.py` | The scorers and the tables below |
| `analysis/rule_check.py` | The sampling rule against brute force |
| `run.sh` | Every step, from the build to `results/` |
| `results/` | Our run: `tables.md`, `grid/cells.csv` (one row per run and n), `grid/summary.json`, `grid/check_truth.json`, the same three for the forms control in `grid-forms/`, `pairs.json`, `edges.json` and `edges-*.json`, `versions.txt` |
| `results/grid-time-pass1/` | The first pass of the time family, kept for the record (see Changed on the way) |
| `captures/` | Every capture of the edge cases, the ten pairs where a stack talks to itself, 40 runs of the grid and 4 of the forms control, with their schedule and the oracle's log |

No key is in the folder. The certificate's key is made in the container when a run starts.

## How it works

**The oracle** (`stacks/rust/src/main.rs`) is rustls 0.23.46 with its default provider, aws-lc-rs 1.19.0, and one key-exchange group swapped for our own. The group is X25519, or X25519MLKEM768 laid out as RFC 10024 sets it: the client sends its ML-KEM-768 encapsulation key and then its X25519 key, and the server sends an ML-KEM ciphertext and then its X25519 key. Its X25519 key follows one of four rules:

| Rule | The key changes |
| --- | --- |
| `fresh` | at every handshake: the control |
| `count:K:P` | every K handshakes, starting P handshakes into the first window. K = 0 never changes it: one key for the process |
| `epoch:T:O` | at every multiple of T ms since the process started, shifted by O ms |
| `ttl:T` | at the first handshake after the key has lived T ms |

A hybrid client reuses its encapsulation key and its X25519 key together. A hybrid server reuses its X25519 key only. Its ML-KEM ciphertext is new every time, because encapsulation is randomized. For every handshake the oracle logs which key it used (a number counted from 0) and the first 8 bytes of its X25519 public key.

With `--forms`, the oracle writes its X25519 key in a different one of 16 forms at each handshake: the point plus one of the eight points of small order, with the top bit of the last byte clear or set. Form 0 is the key as X25519 writes it. A receiver masks that bit and works with a scalar that is a multiple of the cofactor (RFC 7748, section 5), so every form gives every peer the same shared secret: section 7 says that each public key has "several publicly computable public keys that are equivalent to it". The key is the same and the bytes are not. The oracle also logs the form and its first 8 bytes.

**The grid** (`scripts/grid.py`) puts the oracle on the server side and on the client side. An observer captures only some of its handshakes, the probes. Other handshakes go to or come from addresses and ports that the capture filter leaves out.

- **Count family**, 656 runs. Every K in 1, 2, 3, 4, 6, 8, 16 and never, every phase P, and M = 0, 1, 3 or 7 other handshakes between two probes. Both groups, both sides. Eight probes per run.
- **Time family**, 1,024 runs. Epoch and ttl, T = 500 and 2,000 ms, probes D = T/8, T/4, 3T/8, T/2, 5T/8, 3T/4, T and 3T/2 apart, with other handshakes every T/10 or none. Eight repetitions with a random offset and start. X25519MLKEM768, both sides. Each run opens with one handshake the observer does not see (see Changed on the way).
- **Forms control**, 64 runs. The count family's rules for K = 1, 2, 4 and never, M = 0 and 1, every phase, both groups, both sides, with `--forms`. Scored apart, so the numbers of the two families above are those of the oracle without it.

For each run and each n from 1 to 8, the first n probes go to the detector. Its answer is compared with the oracle's log: did two of those n use the same key? A run is set aside, not scored, if the two readers disagree on it, if it has other than eight probes, or if the capture's order of the probes is not the oracle's. None was.

**Two readers of the capture.** `shares_pcap.py` is ours: it rebuilds each TCP stream from the SYN and reads the handshake records up to the first encrypted one. `shares_tshark.py` asks tshark for the same fields. Both give every ClientHello, ServerHello and HelloRetryRequest with its key shares, its PSK and its modes.

**The detector** (`analysis/detect.py`) splits each share into its parts, from the layouts of RFC 10024 (`groups.json`). It compares the key each part stands for (`keyform.py`), not its bytes, and reports a key seen in two connections of one endpoint:

- an X25519 or X448 part by the point it leaves once the cofactor is cleared, after masking the top bit (X25519 only) and reducing modulo p, as RFC 7748, section 5, has a receiver do;
- a P-256, P-384 or P-521 part by its x-coordinate, since a point and its negative give the same shared secret, the x-coordinate (RFC 9846, section 7.4.2);
- an ML-KEM encapsulation key with its integers reduced modulo q. FIPS 203, section 7.2 refuses any other writing, and RFC 10024, section 4.2 has the server check it; reduced here all the same;
- anything else (a ciphertext, a finite-field value) by its bytes.

The method follows the review of lab 024 (see Changed on the way). Keys that are related but not the same, such as a private key and the next one, are not looked for. The same key twice inside one ClientHello is not reuse: RFC 9954, section 3.2, allows the same key_exchange value for the same algorithm in several entries of one ClientHello. With `--bytes` the detector compares the bytes of each part, as it did before. With `--whole` it compares whole key_exchange values, as a naive check would. A server is keyed by address and port, a client by address.

**The wire against the log** (`analysis/check_truth.py`). For every probe, the X25519 bytes in the capture must start with the 8 bytes the oracle logged (in the forms control, the bytes of the form it wrote). This checks the log the grid is scored against, apart from the detector.

## Run it

It needs Docker. Building the image needs the network (Ubuntu packages and Rust crates). The runs do not: every container runs with `--network none` and captures on its own loopback interface, with the capabilities `NET_RAW` and `NET_ADMIN` for tcpdump.

```bash
sh run.sh
```

```bash
sh run.sh score
```

The first command builds the image, runs the pairs, the edges and the grid, and scores them into `results/`. The second scores the captures already in `work/`. Our build took about 20 minutes, most of it Ubuntu packages. On a Mac with 8 cores, shared with other work, the pairs took 6 minutes, the edges 1, the count family 2, the time family 7, because its probes wait for their schedule, and the forms control under a minute. Scoring the grid took 3 minutes.

To check the rule and the key forms without Docker: `python3 -I analysis/rule_check.py` and `python3 -I analysis/keyform_check.py`.

## Reading the output

All the tables are in `results/tables.md`, written by `tables.py` from `results/grid/cells.csv`.

### The detector against the oracle

1,680 runs, 13,440 cells (run × n), nested within each run. The 1,680 cells with n = 1 are left out: one share has nothing to compare. The two readers agreed on all 1,680 captures, and no run was set aside.

| | the oracle's log: reuse among the n | the oracle's log: no reuse |
| --- | ---: | ---: |
| detector, part by part, by key: reuse | 8,607 | 0 |
| detector, part by part, by key: no reuse | 0 | 3,153 |
| part by part, by bytes: reuse | 8,607 | 0 |
| part by part, by bytes: no reuse | 0 | 3,153 |
| whole key_exchange compared: reuse | 5,159 | 0 |
| whole key_exchange compared: no reuse | 3,448 | 3,153 |

The 3,448 that whole values missed are every cell with reuse on the server side in X25519MLKEM768. On the client side, where the encapsulation key repeats with the X25519 key, both ways saw all 3,473. This oracle writes every key the one way X25519 writes it, so comparing bytes part by part gives the same answer as comparing keys. The forms control is where they differ.

For all 13,440 probes, the X25519 bytes on the wire start with the bytes the oracle logged.

### Forms control: one key, other bytes

64 runs, 448 cells with n ≥ 2, the oracle writing its X25519 key in a different form at each handshake. Every handshake finished: the peer, rustls with aws-lc-rs, took every form.

| side, group | cells with reuse | by key | by bytes | whole values | cells without reuse | reported by key |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| server, x25519 | 80 | 80 | 0 | 0 | 32 | 0 |
| server, x25519mlkem768 | 80 | 80 | 0 | 0 | 32 | 0 |
| client, x25519 | 80 | 80 | 0 | 0 | 32 | 0 |
| client, x25519mlkem768 | 80 | 80 | 80 | 0 | 32 | 0 |

Comparing bytes saw reuse only on the client side in X25519MLKEM768, where the encapsulation key repeats in the same bytes. Wherever the X25519 key was the only part that repeated, it saw nothing. For all 512 probes, the bytes on the wire start with the bytes of the form the oracle logged. Fifteen of the 16 forms went on the wire; form 11 would need a 16th handshake in a run, and the runs have at most 15. All 16 are in `keyform_check.py`, which also checks, with its own arithmetic, that a peer derives one shared secret from all 16 forms of a key and all 4 of an X448 key.

### Windows counted in handshakes

Runs that saw the reuse, out of runs, both sides and both groups pooled: four runs for each of the K phases. Every cell of the four tables equals the formula above. Two of them:

**No other handshakes between two probes (D = 1)**

| K | n=2 | n=3 | n=4 | n=8 |
| --- | ---: | ---: | ---: | ---: |
| 1 (a new key every time) | 0/4 | 0/4 | 0/4 | 0/4 |
| 2 | 4/8 | 8/8 | 8/8 | 8/8 |
| 4 | 12/16 | 16/16 | 16/16 | 16/16 |
| 16 | 60/64 | 64/64 | 64/64 | 64/64 |
| never | 4/4 | 4/4 | 4/4 | 4/4 |

**Three other handshakes between two probes (D = 4)**

| K | n=2 | n=3 | n=4 | n=8 |
| --- | ---: | ---: | ---: | ---: |
| 2 | 0/8 | 0/8 | 0/8 | 0/8 |
| 4 | 0/16 | 0/16 | 0/16 | 0/16 |
| 6 | 8/24 | 16/24 | 24/24 | 24/24 |
| 8 | 16/32 | 32/32 | 32/32 | 32/32 |
| 16 | 48/64 | 64/64 | 64/64 | 64/64 |

With seven other handshakes between probes (D = 8), only K = 16 and "never" were ever caught. A key changed every 8 handshakes or sooner was missed in every run, at every n.

### Windows counted in time

Runs that saw the reuse, out of 32, pooled over both sides, T = 500 and 2,000 ms and eight starts. D is the planned spacing; the spacing the capture shows had a median within 0.03 ms of it. In brackets, for epoch, the runs the rule expects to see it, from the spacing on the capture and a uniform phase. Two of the eight tables:

**Epoch, other handshakes every T/10**

| D/T | n=2 | n=3 | n=4 | n=5 | n=8 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1/4 | 25 [25] | 32 [32] | 32 [32] | 32 [32] | 32 [32] |
| 1/2 | 18 [16] | 32 [32] | 32 [32] | 32 [32] | 32 [32] |
| 5/8 | 8 [12] | 24 [24] | 32 [32] | 32 [32] | 32 [32] |
| 3/4 | 17 [8] | 20 [16] | 27 [24] | 32 [32] | 32 [32] |
| 1 | 0 [0] | 0 [0] | 0 [0] | 0 [0] | 0 [0] |
| 3/2 | 0 [0] | 0 [0] | 0 [0] | 0 [0] | 0 [0] |

**ttl, no other handshakes after the opening one**

| D/T | n=2 | n=3 | n=4 | n=5 | n=8 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1/4 | 24 | 32 | 32 | 32 | 32 |
| 1/2 | 23 | 32 | 32 | 32 | 32 |
| 3/4 | 11 | 32 | 32 | 32 | 32 |
| 1 | 0 | 10 | 21 | 29 | 32 |
| 3/2 | 0 | 0 | 0 | 0 | 0 |

The opening handshake, which the observer does not see, makes the key that the first probe reuses. So at n = 2 this table depends on the random start and on how late that handshake made its key, and ttl gets no expectation.

The bracket is an expectation over a uniform phase, and 32 runs are a sample of phases. Over all 512 epoch runs, the phases drawn from the planned start are consistent with uniform (χ² = 9.4 with 7 degrees of freedom, p ≈ 0.22). Within one cell they need not be: in the cell D/T = 3/4 with other handshakes, the planned start fell in the first quarter of a window in 14 runs of 32, where 8 were expected, and 17 runs saw the reuse. Over every epoch cell with n ≥ 2, the detector saw it in 2,498 cells and the rule expects 2,464.8.

At D = T, ttl without other handshakes sits on the boundary of the rule. From the second probe on, each key is born at a probe and expires just as the next probe arrives, so two probes share a key only when the gap between them comes out a little shorter than T. Three probes caught it 10 times in 32 and eight every time, decided by jitter of a few milliseconds.

### The rule against the measurements

| | cells | saw the reuse |
| --- | ---: | ---: |
| Counted in handshakes, (n − 1)·D ≤ (n − 2)·K | 2,892 | 2,892 |
| Counted in time, three consecutive probes within T on the capture's clock | 2,991 | 2,991 |
| Counted in time, n ≥ 3 and no three within T | 3,153 | 1,753 |
| Two probes, any rule that reuses | 1,664 | 851 |
| Three probes, any rule that reuses | 1,664 | 1,224 |
| Control, a new key every handshake | 128 | 0 |

### Pairs: ten stacks, as they come

| Stack | Version |
| --- | --- |
| OpenSSL | 3.5.5 (`openssl s_server`, `s_client`) |
| GnuTLS | 3.8.12 (`gnutls-serv`, `gnutls-cli`) |
| Go | 1.26.8 (`crypto/tls`, our program) |
| rustls | 0.23.46 with aws-lc-rs 1.19.0 (our program, without the oracle) |
| Java | OpenJDK 25.0.5.1 (JSSE, our program) |
| Erlang/OTP | 27, ssl 11.2.12.4 (our escript) |
| Botan | 3.10.0 (`botan tls_server`, `tls_client`) |
| NSS | 3.120 (`selfserv`, `tstclnt`) |
| wolfSSL | 5.9.1 (our program) |
| Mbed TLS | 3.6.5 (our program) |

100 pairs, 32 connections each, all complete. Each stack made 320 handshakes as a server and 320 as a client. **No key repeated across connections**, on either side, in any part, compared by key or by bytes. The groups negotiated, with `*` where the server asked for another share with a HelloRetryRequest:

| server \ client | openssl | gnutls | go | rustls | java | erlang | botan | nss | wolfssl | mbedtls |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| openssl | H | P256 | H | H | H | X | H* | H | H | X |
| gnutls | X | P256 | X | X | X | X | X | X* | P521* | X |
| go | H | X | H | H | H | X | H* | H | H | X |
| rustls | H | P256 | H | H | H | X | X | H | H | X |
| java | H | P256 | H | H | H | X | X | H | H | X |
| erlang | X | X | X | X | X | X | X | X* | X* | X |
| botan | H | P256 | H | H | H | X | H* | H | H | X |
| nss | H | X | H | H | H | X | X | H | H | X |
| wolfssl | H | P256 | H | H | H | X | X | H | H | X |
| mbedtls | X | P256 | X | X | X | X | X | X* | P521* | X |

H is X25519MLKEM768, X is X25519, P256 and P521 are the NIST curves.

Go and rustls clients put the same X25519 value in the X25519MLKEM768 entry and the X25519 entry of one ClientHello, in all 320 of their connections. RFC 9954, section 3.2, allows it, and the detector counts it apart, not as reuse. OpenSSL and Java send two different X25519 values.

### Edge cases

- **HelloRetryRequest.** Against a rustls server that accepts P-256 only, 9 of 10 clients got a HelloRetryRequest in all 8 connections and sent a second ClientHello with a new P-256 share. GnuTLS sent a P-256 share in its first ClientHello and needed none. The two shares of one connection are never counted as reuse.
- **Resumption with a fresh share (psk_dhe_ke).** OpenSSL, Go and Java resumed 7 of 8 connections, GnuTLS 4 of 8. Every resumed ServerHello carried a share, and none repeated. Our rustls program reads the rest of each connection without passing it to rustls, so it never sees the ticket. Our Erlang client waits 300 ms and asks for tickets, yet offered no PSK either, and we did not find why. We left both as they are, so as not to change the oracle that the grid ran on.
- **Resumption with no share (psk_ke).** OpenSSL with PSK-only resumption allowed and preferred: of 8 connections, 7 resumed, and none of the 7 resumed ServerHellos had a key_share, as RFC 9846, section 4.3.9 requires. The first, full handshake had one. The server side has one sample and the detector says "inconclusive". The client still sent a share every time, since it offered both modes.
- **Does the peer accept a repeated share?** The oracle kept one key for 8 connections. In X25519, all 10 clients finished all 8 handshakes against it as a server, and all 10 servers did against it as a client. In X25519MLKEM768, 7 of 10 did each way. Erlang, GnuTLS and Mbed TLS do not offer the group by default, and they failed the fresh control the same way. Every stack that could negotiate the group accepted the repeated share, as RFC 9846, section 4.3.8 requires. The detector reported reuse on all of the 34 accepted runs with one key, and on none of the 34 with a fresh key.

## What a scope check can claim

From the derivation and the grid, a check that compares key shares from outside can say three things, and no more.

- **"Reuse":** two connections carried the same key in one part, whatever bytes it was written in. One pair is enough, and under RFC 9846, section 4.3.8, it is a finding. The detector reports which part (X25519, the ML-KEM encapsulation key), how many connections carried it, and over what time.
- **"No reuse seen among n handshakes over S seconds, the tightest three of them S3 apart":** for an endpoint that holds one key at a time, this rules out any reuse that lasts S3 or longer in time. It says nothing about shorter windows, and nothing about windows counted in connections when the endpoint served other clients in between.
- **"Inconclusive":** fewer than two handshakes with a share. A resumed connection in psk_ke mode has no server share and is not a sample.

So the number Riaan asked for is three, with two conditions: three handshakes whose first and third fall within the shortest window the check means to rule out, compared by the key each share stands for. More handshakes at the same spacing rule out only slightly shorter windows, down to the spacing itself. A per-connection scope cannot be proven from the wire. It can be the default the record states, and every longer scope the wire shows is a finding.

## Limits

- One machine, one day: 2 December 2026 (UTC), Docker Desktop on a Mac with 8 cores, kernel 7.0.14-linuxkit, loopback only. The stacks ran with the settings of their Ubuntu packages and of our small programs, not as any product deploys them.
- The oracle is ours. It is rustls with a key exchange we wrote for the lab, on X25519 from x25519-dalek and ML-KEM-768 from aws-lc-rs. It shows what an observer can find, not how any real stack reuses keys.
- The grid's observer knows which connections belong to the endpoint and sees every probe it makes. A real observer may sit before a load balancer, where "the same endpoint" is several machines with keys of their own. The detector keys a server by address and port and a client by address. The rule assumes one key at a time per endpoint; several keys in use at one address need more probes than keys, and the grid ran no such endpoint.
- The time family has two window lengths, 500 and 2,000 ms, and eight spacings. The rule does not depend on the scale, and `rule_check.py` checks it over the ranges given above, in units of the window. The grid checks that real handshakes behave as the arithmetic says, not every size.
- A client that reused its encapsulation key and not its X25519 key, or the other way, is not in the grid. The oracle's hybrid client reuses both together.
- The forms control rewrites the X25519 key only. A hybrid client that rewrote its encapsulation key would be refused, since RFC 10024, section 4.2 has the server run the encapsulation key check of FIPS 203, section 7.2. Its peer was rustls with aws-lc-rs; lab 024 showed OpenSSL taking all 16 forms.
- The pairs ran while the time family was running, and the edge cases after it ended. The count family ran earlier, in another container from the same image. The forms control ran last, in the container of the time family, with the oracle rebuilt for `--forms` and otherwise the same. Nothing in the pairs or the edge cases depends on time.
- The certificate and its key are made in the container for each run and are not kept. The captures hold only test handshakes between programs in the container.
- The captures in `captures/` (6 MB) are a part of what ran: 97 edge cases, the 10 pairs where a stack talks to itself, 40 runs of the grid and 4 of the forms control. All the captures of our run come to 72 MB and are not in the repository; `run.sh` makes them again.

## Changed on the way

- **The capture lost packets without counting them.** tcpdump writing straight to the folder shared with the Mac lost 1 to 11 hellos in 16 connections, and reported "0 packets dropped by kernel". It now writes inside the container, and the file is moved when the capture stops (`lab.py`, `Capture`). Every scorer checks each capture against the connections the endpoints logged.
- **The logs slowed the clock of the time runs.** In the first pass of the time family, the oracle and the driver wrote their logs line by line to the same shared folder, and a line could take hundreds of milliseconds under load. The driver fell behind its schedule: the spacing on the capture was off the plan by up to 1.2 s, and by more than 326 ms in 1% of the gaps. The detector still matched the oracle's log in all 7,168 cells with n ≥ 2, because both come from the same run. But the D of the time tables was not the D that ran. The logs are now written inside the container and moved at the end (`grid.py`), and the expectation in the time tables is computed from the spacing on the capture, not from the plan. The first pass is in `results/grid-time-pass1/`.
- **Found on review.** An independent review of the code, by an agent that had not written it, found two things. On the server side, the truth was looked up by client port alone, and the other handshakes come from another address that can get the same port: 5 cells were scored as false alarms of the detector when they were not. The truth is now keyed by address and port. And the first probe was the first handshake of its process. It started tens to hundreds of milliseconds late, and in ttl the key was always born at it. Each time run now opens with a handshake the observer does not see. The time family was run a second time with both fixes. The count family has no clock and was kept. A trace remains: when the random start fell less than 100 ms after the opening handshake, the first probe often waited for it, and the first gap came out 20 ms or more short in 77 of those 118 runs, against 30 of the other 906. The time tables use the spacing on the capture, so this moved some probes and changed nothing in the scoring.
- **wolfSSL's server died of SIGPIPE** when it sent its session ticket after the client had closed. Both C programs now ignore SIGPIPE.
- **NSS's tstclnt**: `-q` means "ping the server", not "quiet". It is now `-Q`. tstclnt finishes the handshake with NSS's selfserv and then waits, because selfserv waits for a request. The runner stops it after 3 s and logs that.
- **OpenSSL never resumed with `-reconnect`.** In TLS 1.3 the ticket comes after the handshake, and s_client with nothing on its input closed before reading it. Each client now keeps its input open for 0.5 s, saves its session, and the next one resumes from it.
- **Other work on the same machine.** Lab 024 and other sessions used Docker on the same Mac while the grid ran, with a load average of 11 to 18 on 8 cores. Nothing in the scores depends on the runner's wall clock. The truth is the oracle's own log of the key each handshake used, and the spacing is read from the capture's timestamps. In the second pass, the spacing on the capture was within 13 ms of the plan for 95% of the gaps and within 68 ms for 99%, with the worst at 244 ms. The logs were not the only cause of lateness: the probe handshakes took a millisecond or two at the median, but under load some took hundreds of milliseconds, up to 565 ms in the first pass and 405 ms in the second.
- **Comparing bytes was not enough.** The review of AppSecLab's lab 024, still in progress, found that one X25519 key can be written as 16 byte strings that give every peer the same shared secret (4 for X448), and showed that OpenSSL 3.5.9 and 4.1.0 derive one secret from all of them and refuse none. Our detector compared bytes, so an endpoint that reused its key and rewrote it at each handshake would have passed. It now compares keys (`keyform.py`, after lab 024's `oracle/wire.py`), and the forms control was added to show the difference. The grid, the pairs and the edge cases were scored again: every verdict is the same, since none of their keys was written two ways.
- **A second review** checked the fixes above against the final data and the text against the numbers. Its corrections are in this version: the spacing percentiles, the condition of one key at a time, the ranges of `rule_check.py`, and several wordings.

## Credits

The question this lab answers came from [Riaan Gouws](https://www.linkedin.com/in/riaangouws/), in a public comment on the post about note 015 on 1 December 2026. He also proposed that one connection be the default scope of a key whose share crosses the wire, and that anything longer be a finding. The test is ours; the question and the proposal are his.

The rules this lab reads are [RFC 9846](https://www.rfc-editor.org/rfc/rfc9846), TLS 1.3, by E. Rescorla; [RFC 9954](https://www.rfc-editor.org/rfc/rfc9954), hybrid key exchange in TLS 1.3, by D. Stebila, S. Fluhrer and S. Gueron; [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024), the ML-KEM hybrid groups, by K. Kwiatkowski, P. Kampanakis, B. Westerbaan and D. Stebila; [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748), X25519 and X448, by A. Langley, M. Hamburg and S. Turner; and [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), ML-KEM, by NIST.

Comparing keys instead of bytes comes from the review of AppSecLab's lab 024, which found that a key written another way escapes a byte comparison and tested it against OpenSSL.

The stacks are those of Ubuntu 26.04.1, as Ubuntu and Debian package them:

- [OpenSSL](https://www.openssl.org/) 3.5.5, Apache 2.0.
- [GnuTLS](https://www.gnutls.org/) 3.8.12: the library under the LGPL 2.1 or later, the tools under the GPL 3 or later.
- [Go](https://go.dev/) 1.26.8, BSD-style license.
- [OpenJDK](https://openjdk.org/) 25.0.5.1, GPL 2 with the Classpath exception.
- [Erlang/OTP](https://www.erlang.org/) 27 with ssl 11.2.12.4, Apache 2.0.
- [Botan](https://botan.randombit.net/) 3.10.0, BSD 2-clause.
- [NSS](https://firefox-source-docs.mozilla.org/security/nss/) 3.120, MPL 2.0.
- [wolfSSL](https://www.wolfssl.com/) 5.9.1, GPL 3 or later.
- [Mbed TLS](https://www.trustedfirmware.org/projects/mbed-tls/) 3.6.5, Apache 2.0 or GPL 2 or later.

[rustls](https://github.com/rustls/rustls) 0.23.46 is under Apache 2.0, ISC or MIT. [aws-lc-rs](https://github.com/aws/aws-lc-rs) 1.19.0 is by Amazon Web Services, under ISC and Apache 2.0 or ISC. [x25519-dalek](https://github.com/dalek-cryptography/curve25519-dalek) 2.0.1 and curve25519-dalek 4.1.3 are by the dalek-cryptography authors, BSD 3-clause. The captures are taken by [tcpdump](https://www.tcpdump.org/) 4.99.6, BSD, and read a second time by [tshark](https://www.wireshark.org/) 4.6.4, GPL 2 or later.

None of them is ours. The oracle, the small programs of `stacks/`, the scripts, the readers, the detector and the tables are.
