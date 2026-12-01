# Note 022: static or ephemeral?

Draft. The note is not written yet. The lab answers a question asked in [CycloneDX Discussion 1260](https://github.com/CycloneDX/specification/discussions/1260).

Note 015 found that a CBOM generator, cdxgen, wrote nothing about keys. Its fix, [cdxgen pull request 4922](https://github.com/cdxgen/cdxgen/pull/4922) (merged 29 November 2026, in no release yet), writes one key entry at each call that makes or loads a key, with two properties of its own: `cdx:crypto:keyOrigin` (generated, file, environment, derived, unwrapped, …) and `cdx:crypto:keyScope` (module, call or unknown). On 30 November we asked the CycloneDX project where a CBOM made from source should say whether a key is static or ephemeral. In the answer, Mehrn0ush, of the CBOM working group, suggested an optional property on the key entry, for example `"lifetime": "static" | "ephemeral" | "unknown"`, in the sense of NIST SP 800-56A: an ephemeral key serves one operation or one key-establishment transaction and is not reused; a static key serves many. The same answer said that `keyScope` is close to that and not the same, because "a key created per call and then stored or returned is not ephemeral", and that tools could map what they find onto the value and say `unknown` when the analysis cannot tell.

This lab measures how often a reading of source code gets that value right, and where `unknown` is the honest answer. It writes 216 small Node.js files, every combination of four things that change a key's life, runs each one and measures how many distinct keys its operations used, reads every file with cdxgen, and scores three ways of turning what cdxgen writes into a lifetime.

## What is in the folder

| File | What it is |
| --- | --- |
| `generate.mjs` | Writes the grid into `cases/` and `manifest.json` |
| `cases/aes/…`, `cases/x25519/…` | The 216 files: `cases/<kind>/<how the key is made>/<what happens to it>-<cadence>.mjs` |
| `cases/lib/` | The two modules a key is handed to (`vault-aes.mjs`, `vault-x25519.mjs`), and the inputs of the scripts in `controls/` |
| `cases/controls/` | Nine files outside the grid: four scripts with the loop at the top level of the file, four other ways to write the memoized key, and a file with no key |
| `manifest.json` | One record per file: its four axes, the line and column of the call that makes the key, and two facts a reader of that function can check (see M3 below) |
| `make-fixtures.mjs` | Writes `fixtures/`, the stored values some files read: new random values on every run, git-ignored, so no key is committed |
| `run-case.mjs`, `oracle.mjs`, `oracle.json` | The oracle: run each file, count the keys its operations used; and what it measured in our run (counts only, no key or digest) |
| `score.mjs`, `verdicts.csv` | Reads the CBOMs and `oracle.json` and prints the tables below; one line per file with what was measured, what the scanner wrote and the four answers |
| `cboms/` | What cdxgen wrote: the 13.9.0 release, the merge of pull request 4922 (`da62d8c`), and master on the day of the run (`2547b2e`) |
| `tls/replay.mjs` | TLS 1.3 on the loopback interface: do key shares repeat across connections, and does a server accept one that does? |
| `run.sh`, `results.txt` | Every step, and our run |
| `upstream/cyclonedx/discussion-1260-reply.md` | The numbers as a reply to the discussion, not posted |

## Run it

It needs Docker, `jq`, git, the image of cdxgen 13.9.0 (about 16.5 GB on disk; the tag in the scripts is for Apple silicon and other ARM machines, on Intel or AMD use `v13.9.0-amd64`, which we did not run) and a clone of cdxgen with the two commits the lab runs from source. Pulling the image and fetching the commits need the network; nothing else does. Every container runs with the network off, and the scanned folder is mounted read-only. The source runs inside the release image with the dependencies it already has, through `../011-what-is-a-cbom/merged-fix/run.sh`, so the lab of note 011 must sit beside this one.

```bash
git init cdxgen && cd cdxgen
git remote add origin https://github.com/cdxgen/cdxgen.git
git fetch --depth 1 origin da62d8ccc6765a4a9ba16ed25313689506b00397
git fetch --depth 1 origin 2547b2e7403fa3f5d970b8d6d65c1b18f50b086f
cd -
```

```bash
sh run.sh /path/to/cdxgen > results.txt 2>&1
```

It takes about 20 seconds. Two runs gave the same `results.txt`, byte for byte: the keys are new on every run, and only counts are printed. The grid itself is the same on every run: `generate.mjs` prints one SHA-256 over every file it writes, `ff4ea9f2…`.

One file by hand, after a run (it reads `fixtures/`), and what the scanner wrote about its key:

```bash
docker run --rm --network none -v "$PWD:/lab" -w /lab --entrypoint node \
  ghcr.io/cdxgen/cdxgen:v13.9.0-arm64 run-case.mjs aes/generated/map-each.mjs aes none
```

```bash
jq -r '.components[] | select(.cryptoProperties.assetType == "related-crypto-material")
  | select(any(.properties[]; .value | startswith("aes/generated/map-each.mjs:")))
  | [.properties[] | select(.name | test("keyScope|keyOrigin|sourceLocation")) | "\(.name)=\(.value)"] | join(" ")' \
  cboms/cbom-2547b2e.json
```

## Reading the output

### The grid

Four axes, every combination, 9 × 6 × 2 × 2 = 216 files.

| Axis | Values |
| --- | --- |
| How the key is made | generated in a function; generated when the module loads; generated on first use and kept (memoized with `??=`); derived with HKDF from a stored master secret, with a new random salt each time; the same with a fixed salt; unwrapped (AES-KW) from a file; read from a file; read from an environment variable; made from bytes the caller passes in |
| What happens to it after | used, then dropped (a local variable); stored in a module variable; returned to the caller; cached in a `Map`; kept in a closure; handed to another module |
| Cadence | the code that makes or fetches the key runs once per operation, or once per run |
| Kind of key | an AES-256-GCM data key, one encryption per message; an X25519 private key, one key agreement per peer |

All keys go through WebCrypto (`crypto.subtle`), so every file makes its key with a call the scanner reads: `generateKey`, `deriveKey`, `unwrapKey` or `importKey`. An X25519 key cannot come out of `deriveKey`, so the derived X25519 keys are HKDF bits imported as PKCS #8.

`manifest.json` records two facts about each file that a reader of the function that makes the key can check, without running anything: whether the value the call gives is new each time (generated, or HKDF with a random salt), stored outside the program (a file, the environment, a wrapped blob read from a file, HKDF with a fixed salt), made at most once by construction (at the top level, or memoized), or up to a caller outside the file; and whether the key stays in that function and serves one operation, stays there and serves a loop, or leaves it.

### What was measured

Each file exports `main(messages)`, and `run-case.mjs` calls it with eight messages (for X25519, eight peers' public keys), in a process of its own. Before it loads the file, it wraps the two operations of the lab, `SubtleCrypto.encrypt` with AES-GCM and `SubtleCrypto.deriveBits` with X25519, so that each call exports the key it was given and keeps a SHA-256 of it. The files are not changed. Eight distinct keys for eight operations is ephemeral; one key is static; any other count would be printed as it is (none came out).

The 24 files whose key bytes come from the caller run twice: with a caller that passes new bytes on every call, and with one that passes the same bytes.

```text
files run: 216 (240 runs, 240 with 8 operations and no error)
measured lifetime: ephemeral 24, static 180, caller decides 12
```

| How the key is made | Cadence: once per operation | Once per run |
| --- | --- | --- |
| Generated in a function | ephemeral 12 | static 12 |
| Generated when the module loads | static 12 | static 12 |
| Generated on first use, kept | static 12 | static 12 |
| HKDF, new random salt | ephemeral 12 | static 12 |
| HKDF, fixed salt | static 12 | static 12 |
| Unwrapped from a file | static 12 | static 12 |
| Read from a file | static 12 | static 12 |
| Read from the environment | static 12 | static 12 |
| Bytes from the caller | caller decides 12 (ephemeral with the first caller, static with the second) | static 12 |

Each cell is 12 files: the six things done with the key, for both kinds of key. The two kinds never differ. The 72 files that read a stored key used exactly that key, 72 of 72.

What the table says: a key is ephemeral only when its value is new each time **and** the code that makes it runs once per operation. Whether the key is stored, returned, cached or kept in a closure changes nothing by itself: 20 of the 24 ephemeral keys are stored or returned (a module variable that each message overwrites, a `Map` keyed by message, a closure made per message, a key returned to a caller that uses it once, a key handed to another module before each message).

### What the scanner writes

The 13.9.0 release writes four algorithm entries for the whole folder and no key entry, as in note 015. The merge of pull request 4922 and master of 1 December write 265 key entries each, with one at the line of the call that makes the key in each of the 216 files, and the same `keyScope` and `keyOrigin` in both, 216 of 216.

`keyScope` is where the call sits: `call` inside any function, `module` at the top level, and `module` again when the result is assigned with `=` to a name declared at the top level ([`pathScope`](https://github.com/cdxgen/cdxgen/blob/2547b2e7403fa3f5d970b8d6d65c1b18f50b086f/lib/inventory/analyzer.js#L5844-L5854), [`bindKeyDescriptor`](https://github.com/cdxgen/cdxgen/blob/2547b2e7403fa3f5d970b8d6d65c1b18f50b086f/lib/inventory/analyzer.js#L5859-L5866) and [`bindKeyResult`](https://github.com/cdxgen/cdxgen/blob/2547b2e7403fa3f5d970b8d6d65c1b18f50b086f/lib/inventory/analyzer.js#L5963) at `2547b2e`). What the scanner wrote, by how the key is made (24 files each):

| How the key is made | `keyScope` | `keyOrigin` |
| --- | --- | --- |
| Generated in a function | call 20, module 4 (stored in a module variable) | generated |
| Generated when the module loads | module 24 | generated |
| Generated on first use, kept (`??=`) | call 24 | generated |
| HKDF, new random salt | call 20, module 4 | derived (AES) 12, unknown (X25519) 12 |
| HKDF, fixed salt | call 20, module 4 | derived (AES) 12, unknown (X25519) 12 |
| Unwrapped from a file | call 20, module 4 | unwrapped |
| Read from a file | call 20, module 4 | file |
| Read from the environment | call 20, module 4 | environment |
| Bytes from the caller | call 20, module 4 | unknown |

Two pairs show what neither property can carry. The 24 files with a new key made once per operation and their 24 twins made once per run have the same `keyScope` and `keyOrigin`, file by file, and opposite lifetimes. So do the 24 files that derive with a random salt and their 24 twins with a fixed salt (12 of those pairs have opposite lifetimes; in the other 12 both are static).

### Three mappings, and a fourth

`score.mjs` turns each key entry into a lifetime four ways:

- **M1**, scope as lifetime: `module` is static, `call` is ephemeral, `unknown` is unknown.
- **M2**, M1 with the caveat of the discussion: a key that is stored or returned is static. Whether a file stores or returns its key is taken from the grid (every flow except "used, then dropped"), so M2 is the rule with a perfect detector, and its errors are the rule's.
- **M3**, the honest rule: a lifetime only where the source proves it, from the two facts in `manifest.json`. Static when the value is stored outside the program, when the key is made at most once by construction, or when the key stays in its function and serves a loop there; ephemeral when a new value stays in its function and serves one operation; unknown otherwise.
- **M4**, the same honesty with only what the scanner writes: `keyOrigin` file, environment or literal is static; everything else is unknown.

A right answer is the measured lifetime, or `unknown` where the caller decides. Right / wrong / unknown, by part of the grid:

| Mapping | All 216 | Made fresh (48) | Made once (48) | Stored (96) | Bytes from the caller (24) |
| --- | --- | --- | --- | --- | --- |
| M1, scope as lifetime | 66 / 150 / 0 | 24 / 24 / 0 | 24 / 24 / 0 | 16 / 80 / 0 | 2 / 22 / 0 |
| M2, stored or returned is static | 158 / 58 / 0 | 24 / 24 / 0 | 44 / 4 / 0 | 80 / 16 / 0 | 10 / 14 / 0 |
| M3, honest | 166 / 0 / 50 | 8 / 0 / 40 | 48 / 0 / 0 | 96 / 0 / 0 | 14 / 0 / 10 |
| M4, honest with the scanner's properties | 60 / 0 / 156 | 0 / 0 / 48 | 0 / 0 / 48 | 48 / 0 / 48 | 12 / 0 / 12 |
| M1, `keyOrigin` file or environment first | 106 / 110 / 0 | 24 / 24 / 0 | 24 / 24 / 0 | 56 / 40 / 0 | 2 / 22 / 0 |
| M2, `keyOrigin` file or environment first | 166 / 50 / 0 | 24 / 24 / 0 | 44 / 4 / 0 | 88 / 8 / 0 | 10 / 14 / 0 |

The confusion tables (rows: measured; columns: answered):

```text
M1  keyScope as lifetime (module -> static, call -> ephemeral, unknown -> unknown)
  measured \ answered   ephemeral     static    unknown   no entry   files
  ephemeral                    20          4          0          0      24
  static                      134         46          0          0     180
  caller decides               10          2          0          0      12

M2  M1, and a key that is stored or returned is static
  measured \ answered   ephemeral     static    unknown   no entry   files
  ephemeral                     4         20          0          0      24
  static                       26        154          0          0     180
  caller decides                2         10          0          0      12

M3  honest: a lifetime only where the source proves it
  measured \ answered   ephemeral     static    unknown   no entry   files
  ephemeral                     4          0         20          0      24
  static                        0        150         30          0     180
  caller decides                0          0         12          0      12
```

The column that matters most is "Made fresh": 48 keys whose value is new each time, where nothing but the structure of the code decides. Scope alone gets 24 of 48. The caveat also gets 24 of 48, but the other 24: M1 is wrong on the keys made once per run (it calls them ephemeral because the call is inside a function), M2 on the keys made once per operation and then stored or returned (it calls them static). The stored keys are mostly a matter of reading `keyOrigin` first; M1 still calls the keys unwrapped from a file and derived with a fixed salt ephemeral, because `unwrapped` and `derived` do not say whether the input is stored.

### Where `unknown` is the honest answer

M3 answers a lifetime for 154 files, all right, and says unknown for 62:

- **12 files where only the caller can decide.** The key is made from bytes passed in, once per operation. The same file measured ephemeral with one caller and static with the other. No reading of the file can answer, and `unknown` is the right value.
- **40 files with a new key that leaves the function that makes it** (stored in a module variable, returned, cached, kept in a closure, handed to another module). Measured: 20 ephemeral, 20 static. What decides is how often the callers run the function that makes the key, which in this grid is written elsewhere in the same file. A reader of the function cannot answer; a reader that followed the callers might.
- **10 files whose key comes from the caller's bytes and leaves its function**, run once per run. All measured static, for the same reason as the 40.

M4 shows what a consumer of today's properties can claim honestly: static for the 48 keys whose `keyOrigin` is file or environment, nothing else. `generated` with `module` is not enough to say static: the controls below include keys made at the top level of a script, inside its loop, that are ephemeral.

### The controls

```text
aes-script-loop     measured ephemeral    scope module, origin generated; M1 says static (wrong)
aes-script-once     measured static       scope module, origin generated; M1 says static (right)
x25519-script-loop  measured ephemeral    scope module, origin generated; M1 says static (wrong)
x25519-script-once  measured static       scope module, origin generated; M1 says static (right)
aes-lazy-if         measured static       scope module, origin generated; M1 says static (right)
aes-lazy-if-promise measured static       scope module, origin generated; M1 says static (right)
aes-lazy-or-assign  measured static       scope call, origin generated; M1 says ephemeral (wrong)
x25519-lazy-if      measured static       scope module, origin generated; M1 says static (right)
no-key              measured no operation key entries in the file: 0
```

A script that makes a new key inside a loop at the top level is ephemeral, and its scope is `module`. The memoized key of the grid is written `pending ??= crypto.subtle.generateKey(…)`; written `if (!cached) cached = …`, as in cdxgen's own test fixture (`test/data/cbom-js-keys/k06-memo.js`), it gets `module`, and written `cached ||= …` it gets `call`: the binding that turns `call` into `module` follows the `=` operator only. That is a detail of the scanner, not of the lifetime: all four forms make one key for the run.

### TLS 1.3: a repeated key share is accepted

RFC 9846, the current TLS 1.3, says in section 4.3.8 that clients and servers must not reuse a key share across connections, and that receivers must permit reuse by the peer, because RFC 8446 allowed it. `tls/replay.mjs` runs a Node.js TLS server and client on the loopback interface, through a relay that keeps the first record of each side:

```text
TLS 1.3 on 127.0.0.1, Node.js v26.12.1, OpenSSL 3.5.9
8 handshakes by the Node.js client, through a relay that keeps the first record of each side
  client key share X25519MLKEM768 (8 offered): 8 distinct
  client key share X25519 (8 offered): 8 distinct
  server key share X25519MLKEM768 (8 sent): 8 distinct
the ClientHello of handshake 1 sent again 2 times, a new random each time, the same key shares (X25519MLKEM768, X25519):
  replay 1: ServerHello, server key share X25519MLKEM768, not seen before
  replay 2: ServerHello, server key share X25519MLKEM768, not seen before
```

This implementation made a new share for every connection, on both sides. A client that sent the same share again was answered with a ServerHello both times. So the protocol's name says what the rule is; whether a given share was ephemeral shows only when the shares of several connections are compared.

## Limits

- One tool, at two commits that are in no release, on 1 December 2026 (UTC). Both commits gave the same answers. The release writes no key entry.
- The files are small and written for this test, by the people who scored them. They cover nine ways to make a key and six things to do with it, through WebCrypto only; Node's `KeyObject` calls, libraries such as jose, and keys that reach the code through a framework are not in the grid.
- The lifetime is measured over eight operations in one run of the file. A key read from a file is static over those eight; whether the file changes between deployments is outside the test.
- M2 and M3 are rules applied to facts recorded in `manifest.json`, not a tool. Their numbers measure the rules with a perfect reader of those facts. M3 was written after the grid was designed, by the same people; its 0 wrong says the rule holds on these 216 files and the controls, not that a tool which implements it would.
- "Ephemeral" here means one key per operation, counted at the operation the file performs (an encryption, a key agreement). A data key used for one message and then stored to decrypt that message later would count as ephemeral here; no file of the grid does that.
- The TLS case ran one implementation, Node.js 26.12.1 with OpenSSL 3.5.9, against itself on the loopback interface. The replayed ClientHello stops after the ServerHello: the relay does not hold the private key of the client share, so no replay finished a handshake.
- At the top of its output cdxgen prints an environment audit that names a variable of its own image. It is not about this lab.

## Credits

The suggestion this lab tests, a `lifetime` value on the key entry and the caveat that code scope is not lifetime, is [Mehrn0ush](https://github.com/Mehrn0ush)'s, of the CycloneDX CBOM working group, in [Discussion 1260](https://github.com/CycloneDX/specification/discussions/1260), where [Steve Springett](https://github.com/stevespringett) asked the working group for suggestions. The questions that led to key entries in cdxgen came from a reader of note 011, [Riaan Gouws](https://www.linkedin.com/in/riaangouws/) (note 015). The tests are ours; the suggestion and the questions are theirs.

[cdxgen](https://github.com/cdxgen/cdxgen) is an OWASP Foundation project, written by Prabhu Subramanian and its contributors, under the Apache 2.0 license; the key entries and their `keyScope` and `keyOrigin` properties are from its pull request 4922. The CBOM format is part of [OWASP CycloneDX](https://cyclonedx.org/capabilities/cbom/), published as ECMA-424. The definitions of static and ephemeral keys are NIST's ([SP 800-56A Rev. 3](https://csrc.nist.gov/pubs/sp/800/56/a/r3/final), [SP 800-57 Part 1 Rev. 5](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)). TLS 1.3 is [RFC 9846](https://www.rfc-editor.org/rfc/rfc9846), by E. Rescorla. [Node.js](https://nodejs.org/) and [OpenSSL](https://www.openssl.org/), which run the files, are by their contributors, under the MIT license and the Apache 2.0 license. None of them is ours. The files of `cases/`, the scripts and the tables are.
