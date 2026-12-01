# Note 022: static or ephemeral?

Draft. The note is not written yet. The lab answers a question asked in [CycloneDX Discussion 1260](https://github.com/CycloneDX/specification/discussions/1260), and its numbers were posted there on 1 December 2026, as [this reply](https://github.com/CycloneDX/specification/discussions/1260#discussioncomment-20053764).

Note 015 found that a CBOM generator, cdxgen, wrote nothing about keys. Its fix, [cdxgen pull request 4922](https://github.com/cdxgen/cdxgen/pull/4922) (merged 29 November 2026, in no release yet), writes one key entry at each call that makes or loads a key, with two properties of its own: `cdx:crypto:keyOrigin` (generated, file, environment, derived, unwrapped, …) and `cdx:crypto:keyScope` (module, call or unknown). On 30 November we asked the CycloneDX project where a CBOM made from source should say whether a key is static or ephemeral. Mehrn0ush, who contributes to the cryptography part of the specification, answered with a suggestion: an optional value on the key entry, for example `"lifetime": "static" | "ephemeral" | "unknown"`, in the sense of NIST SP 800-56A. Ephemeral: generated for a single operation or key-establishment transaction and not reused. Static: used over a long period, across many. The same answer said that code scope is close to that and not the same ("a key created per call and then stored or returned is not ephemeral"), and that a tool could map what it finds onto the value and say `unknown` when its analysis cannot tell.

This lab measures where a reading of source code can give that value, and where `unknown` is the honest one. It writes 216 small Node.js files, every combination of four things that change a key's life, runs each one several ways and counts the distinct keys its operations used, and reads every file with cdxgen.

## What is in the folder

| File | What it is |
| --- | --- |
| `generate.mjs` | Writes the grid into `cases/` and `manifest.json` |
| `cases/aes/…`, `cases/x25519/…` | The 216 files: `cases/<kind>/<how the key is made>/<what happens to it>-<cadence>.mjs` |
| `cases/lib/` | The two modules a key is handed to (`vault-aes.mjs`, `vault-x25519.mjs`), and the inputs of the scripts in `controls/` |
| `cases/controls/` | Eleven files outside the grid: four scripts with the loop at the top level of the file, four files that memoize a key in three other ways (two of them repeat one way, for each kind of key), two that check the oracle, and one with no key |
| `manifest.json` | One record per file: its four axes, the line and column of the call that makes the key, and the facts the rules below use |
| `make-fixtures.mjs` | Writes `fixtures/`, the stored values some files read: new random values on every run, git-ignored, so no key is committed |
| `run-case.mjs`, `oracle.mjs`, `oracle.json` | The oracle: run each file, count the keys its operations used; and what it measured in our run (counts only, no key or digest) |
| `cross-check.mjs` | A second oracle that never exports a key: it gives every operation the same input and compares the outputs |
| `score.mjs`, `verdicts.csv` | Reads the CBOMs and `oracle.json` and prints the tables below; one line per file with what was measured, what the scanner wrote and the five readings |
| `cboms/` | What cdxgen wrote: the 13.9.0 release, the merge of pull request 4922 (`da62d8c`), and master on the day of the run (`2547b2e`) |
| `tls/replay.mjs` | TLS 1.3 on the loopback interface: do key shares repeat across connections, and does a server accept one that does? |
| `run.sh`, `results.txt` | Every step, and our run |
| `extra-checks.sh`, `checks/`, `results-extra-checks.txt` | Every file run ten more times with its calls at once; the folder scanned with other settings and each file scanned alone, compared with the scan the lab keeps |
| `upstream/cyclonedx/discussion-1260-reply.md` | The numbers as a reply to the discussion, [posted on 1 December 2026](https://github.com/CycloneDX/specification/discussions/1260#discussioncomment-20053764) |
| `upstream/cyclonedx/discussion-1260-reply-2.md` | A second reply the same day, after two answers from the project: the counts by unit (operation, call of the entry point, process), [as posted](https://github.com/CycloneDX/specification/discussions/1260#discussioncomment-20058097) |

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

It takes under a minute. Two runs gave the same `results.txt`, byte for byte: the keys are new on every run, and only counts are printed. The grid is the same on every run: `generate.mjs` prints one SHA-256 over every file it writes, `03f85f74…`.

The extra checks take about eight minutes more, and need the lab of note 015 beside this one (one of the settings borrows its `package.json`):

```bash
sh extra-checks.sh /path/to/cdxgen > results-extra-checks.txt 2>&1
```

One file by hand, after a run (it reads `fixtures/`), called two ways:

```bash
docker run --rm --network none -v "$PWD:/lab" -w /lab --entrypoint node \
  ghcr.io/cdxgen/cdxgen:v13.9.0-arm64 run-case.mjs aes/generated/returned-once.mjs aes none batch
```

```bash
docker run --rm --network none -v "$PWD:/lab" -w /lab --entrypoint node \
  ghcr.io/cdxgen/cdxgen:v13.9.0-arm64 run-case.mjs aes/generated/returned-once.mjs aes none single
```

The first reports one key for eight operations, the second eight. The last argument can also be `concurrent`.

## Reading the output

### The grid

Four axes, every combination, 9 × 6 × 2 × 2 = 216 files.

| Axis | Values |
| --- | --- |
| How the key is made | generated in a function; generated when the module loads; generated on first use and kept (memoized as a promise, with `??=`); derived with HKDF from a stored master secret, with a new random salt each time; the same with a fixed salt; unwrapped (AES-KW) from a file; read from a file; read from an environment variable; made from bytes the caller passes in |
| What happens to it after | used, then dropped (a local variable); stored in a module variable; returned to the caller; cached in a `Map`; kept in a closure; handed to another module |
| Cadence | the code that makes or fetches the key runs once per operation, or once per call of `main` |
| Kind of key | an AES-256-GCM data key, one encryption per message; an X25519 private key, one key agreement per peer |

All keys go through WebCrypto (`crypto.subtle`), so every file makes its key with a call the scanner reads: `generateKey`, `deriveKey`, `unwrapKey` or `importKey`. An X25519 key cannot come out of `deriveKey`, so the derived X25519 keys are HKDF bits imported as PKCS #8.

Every file exports `main(messages)` and performs one operation per message. Who calls `main`, and with how many messages at a time, is not in the file.

### What was measured, and in what unit

An operation is one encryption or one key agreement. `run-case.mjs` gives a file eight of them, in a process of its own. Before it loads the file, it wraps `SubtleCrypto.encrypt` with AES-GCM and `SubtleCrypto.deriveBits` with X25519, so that each call exports the key it was given and keeps a SHA-256 of it. The files are not changed. Eight distinct keys for eight operations is **ephemeral**; one key is **static**. So the unit is the operation and the horizon is eight operations in one process.

No file decides how it is called, so each one runs several times:

- with `main` called once with the eight messages; called eight times with one message, one call after the other; and called eight times with one message, all at once;
- for the 24 files whose key bytes come from the caller, each of those with a caller that passes new bytes every time and one that passes the same bytes.

A file has a lifetime of its own when every run agrees. Otherwise **the caller decides**.

```text
files run: 216 (720 runs, 720 with 8 operations and no error)
measured lifetime, over every run of a file: ephemeral 24, caller decides 48, static 144
what decides, where the caller does: calls 24, bytes 10, calls and bytes 14

  main called once with the eight messages: ephemeral 24, static 180, caller decides 12
  main called eight times with one message, one call after the other: ephemeral 44, static 150, caller decides 22
  main called eight times with one message, all at once: ephemeral 48, static 150, caller decides 18
```

| How the key is made | Made once per operation | Made once per call of `main` |
| --- | --- | --- |
| Generated in a function | ephemeral 12 | caller decides 12 |
| HKDF, new random salt | ephemeral 12 | caller decides 12 |
| Bytes from the caller | caller decides 12 | caller decides 12 |
| Generated when the module loads | static 12 | static 12 |
| Generated on first use, kept | static 12 | static 12 |
| HKDF, fixed salt; unwrapped; file; environment | static 48 | static 48 |

Each cell of the first five rows is 12 files: the six things done with the key, for both kinds of key. The two kinds never differ. The 72 files that read a stored key used exactly that key in every run.

What the table says:

- A key is ephemeral in every run only when its value is new each time and the code that makes it runs once per operation.
- A key whose value is stored, or that is made once per load of the module, is static however the file is called.
- For the 48 others the answer is not in the file. In 38 of them the way `main` is called changes it, and in the other 10 only the bytes the caller passes. A key made once per call of `main` is one key for eight messages when the call brings eight, and eight keys when it brings one: a key per batch, or per session, is in this group.

Calls made at once change two things that calls in turn do not. A `Map` under one fixed name, filled by `if (!keys.has(name)) keys.set(name, await …)`, gives one key in turn and eight at once: every call passes the check before any call sets the entry. And a key made from the caller's bytes and handed to another module before each message gives eight keys in turn and one at once: the eight calls overwrite the other module's variable before the first one uses it. Ten more runs of every file with its calls at once gave the same counts every time (`results-extra-checks.txt`).

`cross-check.mjs` checks the oracle with another method. It gives every operation the same input (the same message with the same IV, or the same peer's public key), so two operations give the same output exactly when they used the same key, and it counts distinct outputs without ever exporting a key. It agrees with the oracle in 738 of 738 runs. Two controls show that both oracles can report something else than eight or one: a file that replaces its key every four operations measures "2 keys for 8 operations" with its calls in turn, and a file that imports the same bytes as a new key object for every operation measures one key.

### What the scanner writes

The 13.9.0 release writes four algorithm entries for the whole folder and no key entry, as in note 015. The merge of pull request 4922 and master of 1 December write 267 key entries each, one at the line of the call that makes the key in each of the 216 files, with the same `keyScope` and `keyOrigin` in both, 216 of 216. Scanning each file alone, or the folder with five other settings, gives the same two properties in 216 of 216 (`results-extra-checks.txt`).

cdxgen's documentation does not call `keyScope` a lifetime: it "says whether a module-level binding holds the key (`module`) or it lives only inside a function (`call`)" ([`docs/ADVANCED.md`](https://github.com/cdxgen/cdxgen/blob/2547b2e7403fa3f5d970b8d6d65c1b18f50b086f/docs/ADVANCED.md#L1387-L1388)). In the source that is `call` inside any function, `module` at the top level, and `module` again when the result is assigned with `=` to a name declared at the top level ([`pathScope`](https://github.com/cdxgen/cdxgen/blob/2547b2e7403fa3f5d970b8d6d65c1b18f50b086f/lib/inventory/analyzer.js#L5844-L5854), [`bindKeyDescriptor`](https://github.com/cdxgen/cdxgen/blob/2547b2e7403fa3f5d970b8d6d65c1b18f50b086f/lib/inventory/analyzer.js#L5859-L5866) and [`bindKeyResult`](https://github.com/cdxgen/cdxgen/blob/2547b2e7403fa3f5d970b8d6d65c1b18f50b086f/lib/inventory/analyzer.js#L5963) at `2547b2e`). What it wrote, by how the key is made (24 files each):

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

Two sets of pairs show what the two properties cannot carry. A fresh key made once per operation and its twin made once per call of `main` get the same `keyScope` and `keyOrigin` in 24 of 24 pairs; their measured lifetimes differ in all 24 when `main` gets the eight messages in one call, in 4 when it gets one message per call in turn, and in none when those calls are made at once. HKDF with a new salt and with a fixed salt get the same entry in 24 of 24 pairs; the first is ephemeral or decided by the caller, the second always static.

### Five readings of the entry

`score.mjs` turns each key entry into a lifetime five ways. **Only M1 and M4 use nothing but what the scanner wrote.** M2s, M2u and M3 are rules that the script applies to facts the generator recorded for each file: they measure a rule as if a perfect reader had found those facts, and they are not the result of any tool.

- **M1**, `keyScope` read as a lifetime: `module` is static, `call` is ephemeral. Nobody proposed this as it stands, and the scanner does not claim it; it is the plainest way to map scope onto the value, and the baseline for the rest.
- **M2s** and **M2u**, M1 with the caveat of the discussion, read two ways: a key that is stored or returned is static, or it is unknown. The discussion says such a key "is not ephemeral", and that a tool should say unknown when it cannot tell; which of the two a tool should write is our reading, not a quotation. A key counts as stored or returned in every flow except "used, then dropped", and when it is made at load or memoized.
- **M3**, only what holds without looking at the callers of the code that makes the key: static when the value is stored outside the program (a file, the environment, a wrapped blob read from a file, HKDF with a fixed salt) or the key is made at most once per load of the module by construction (at the top level outside any loop, or memoized as a promise); ephemeral when a new value stays in its function and serves one operation there; unknown otherwise.
- **M4**, the scanner's properties and nothing they do not prove: `keyOrigin` file, environment or literal is static; everything else is unknown.

For the 168 files that decide their own lifetime, an answer is right, wrong or unknown. For the 48 the caller decides, `unknown` is the only answer that holds for every caller; a definite value there is counted apart, not as right or wrong.

| Reading | The file decides (168): right / wrong / unknown | The caller decides (48): unknown / definite |
| --- | --- | --- |
| M1, `keyScope` as a lifetime | 60 / 108 / 0 | 0 / 48 |
| M2s, stored or returned is static | 132 / 36 / 0 | 0 / 48 |
| M2u, stored or returned is unknown | 44 / 20 / 104 | 32 / 16 |
| M3, what holds without the callers | 148 / 0 / 20 | 48 / 0 |
| M4, the scanner's properties only | 48 / 0 / 120 | 48 / 0 |
| M1, `keyOrigin` file or environment first | 100 / 68 / 0 | 0 / 48 |
| M2s, `keyOrigin` file or environment first | 140 / 28 / 0 | 0 / 48 |

```text
M1   keyScope read as a lifetime (module -> static, call -> ephemeral); a baseline, not what the scanner claims
  measured \ answered   ephemeral     static    unknown   no entry   files
  ephemeral                    20          4          0          0      24
  static                      104         40          0          0     144
  caller decides               40          8          0          0      48

M2s  M1, and a key that is stored or returned is static (a rule on the grid's facts, not a tool)
  measured \ answered   ephemeral     static    unknown   no entry   files
  ephemeral                     4         20          0          0      24
  static                       16        128          0          0     144
  caller decides                8         40          0          0      48

M3   only what holds without the callers of the code that makes the key (a rule on the grid's facts, not a tool)
  measured \ answered   ephemeral     static    unknown   no entry   files
  ephemeral                     4          0         20          0      24
  static                        0        144          0          0     144
  caller decides                0          0         48          0      48
```

How to read them:

- **These counts follow the grid.** Six of the nine ways to make a key give a static key whatever else the file does, so 144 of 216 are static by construction. None of the numbers is a rate for real code.
- **M1 is wrong mostly on keys that are loaded, not made.** 80 of its 108 errors are keys read from a file or the environment, unwrapped or derived with a fixed salt inside a function, which get `call`. Reading `keyOrigin` first fixes the 40 read from a file or the environment. `unwrapped` and `derived` do not say whether the input is stored. 24 more are the memoized key written with `??=` (see the controls).
- **On the 24 ephemeral keys, M1 is right for 20 and M2s for 4.** The 20 that M2s calls static are keys made once per operation and then stored or returned (next section).
- **M3 has no wrong answer here because we wrote it that way**, after the measurements. Its first version also said static for a key that stays in its function and serves a loop. That does not hold without the callers: the loop runs once when `main` gets one message. The clause covered 6 files, all of them "caller decides", and it came out.

### A key created per call and then stored or returned

The grid has 20 files that make a fresh key once per operation and then store or return it (16 of them get `keyScope` `call`, and the 4 that use a module variable get `module`). All 20 measured ephemeral in every run: each key served exactly one operation.

| Where the key is after its one operation | Files | How |
| --- | --- | --- |
| Handed back, gone when the caller lets go | 8 | returned by the function that makes it and used once by the caller; captured by a closure made per message |
| Retained, never used again in the run | 12 | a module variable that the next message overwrites; a `Map` entry per message; another module's variable, replaced before each message |

None of these 20 keys was reused, so storing or returning them did not make them static. The grid also has the opposite case: in 6 files a key is made from new bytes of the caller on every call and kept in a module variable or in another module, and when the eight calls come at once the last key written serves all eight operations. There storage is what allowed the reuse. In both cases what decides is the code that calls. Whether a key that stays reachable but is never used again should count as ephemeral is a question of definition, and this lab cannot answer it: it measures use, over eight operations. With that limit, `unknown` fits these files better than `static`, which is what the discussion's "unknown when the analysis cannot tell" would give.

### Where `unknown` is the honest answer

M3 gives a value for 148 files and says unknown for 68:

- **48 where the caller decides.** In 38 the way `main` is called changes the result, in the other 10 only the bytes the caller passes. No reading of the file can answer.
- **20 measured ephemeral**, where a fresh key leaves the function that makes it and what decides is outside that function: its callers elsewhere in the file, and for 4 of them the module the key is handed to. A reader of that function cannot answer. One that followed calls through the file might; in an application those callers may be in other files.

M4 shows what a consumer of today's properties can claim without guessing: static for the 48 keys whose `keyOrigin` is file or environment. `generated` with `module` is not enough: two of the controls below make a new key inside a loop at the top level of a script, get `module`, and are ephemeral.

### The controls

Measured with the calls in turn, and with the calls at once where that differs:

```text
aes-script-loop            measured ephemeral                                     scope module, origin generated; M1 says static (wrong)
aes-script-once            measured static                                        scope module, origin generated; M1 says static (right)
x25519-script-loop         measured ephemeral                                     scope module, origin generated; M1 says static (wrong)
x25519-script-once         measured static                                        scope module, origin generated; M1 says static (right)
aes-lazy-if                measured static; at once ephemeral                     scope module, origin generated; M1 says static (the caller decides)
aes-lazy-if-promise        measured static                                        scope module, origin generated; M1 says static (right)
aes-lazy-or-assign         measured static; at once ephemeral                     scope call, origin generated; M1 says ephemeral (the caller decides)
x25519-lazy-if             measured static; at once ephemeral                     scope module, origin generated; M1 says static (the caller decides)
aes-rotate-every-4         measured 2 keys for 8 operations; at once ephemeral    scope module, origin generated; M1 says static (the caller decides)
aes-same-bytes-new-object  measured static                                        scope call, origin unknown; M1 says ephemeral (wrong)
no-key                     measured no operation                                  key entries in the file: 0
```

Two things about the memoized key. The grid writes it `pending ??= crypto.subtle.generateKey(…)`: the promise is kept, with no `await` between the check and the assignment, so it is one key however the calls arrive. Written `if (!cached) cached = await …` or `cached ||= await …`, it is one key when the calls come in turn and eight when the first eight come at once, because every call passes the check before the first key exists. Later calls would reuse the last one; eight operations do not show that.

And the scanner: `if (!cached) cached = …`, the form of cdxgen's own test fixture (`test/data/cbom-js-keys/k06-memo.js`), gets `module`, while `??=` and `||=` get `call`. The binding that turns `call` into `module` follows the `=` operator only. It accounts for 24 of M1's errors.

### TLS 1.3: a repeated key share is accepted

RFC 9846, the current TLS 1.3, says in section 4.3.8 that clients and servers must not reuse a key share across connections, and that receivers must permit reuse by the peer, because RFC 8446 allowed it. `tls/replay.mjs` runs a Node.js TLS server and client on the loopback interface, through a relay that keeps the first record of each side. A hybrid share is two shares in one, so its parts are compared one by one:

```text
TLS 1.3 on 127.0.0.1, Node.js v26.12.1, OpenSSL 3.5.9
8 handshakes by the Node.js client, through a relay that keeps the first record of each side
  client key share X25519MLKEM768 (8 offered): ML-KEM part 8 distinct, X25519 part 8 distinct
  client key share X25519 (8 offered): whole share 8 distinct
  server key share X25519MLKEM768 (8 sent): ML-KEM part 8 distinct, X25519 part 8 distinct
the ClientHello of handshake 1 sent again 2 times, a new random each time, the same key shares (X25519MLKEM768, X25519):
  replay 1: ServerHello, server key share X25519MLKEM768: ML-KEM part not seen before, X25519 part not seen before
  replay 2: ServerHello, server key share X25519MLKEM768: ML-KEM part not seen before, X25519 part not seen before
```

This implementation made a new share for every connection, on both sides and in both parts. A client that sent the same share again was answered with a ServerHello both times. So the protocol's name says what the rule is; whether a given share was ephemeral shows only when the shares of several connections are compared.

## Limits

- One tool, at two commits that are in no release, on 1 December 2026 (UTC). Both commits gave the same answers. The release writes no key entry.
- The files are small and written for this test, by the people who compared them. They cover nine ways to make a key and six things to do with it, through WebCrypto only; Node's `KeyObject` calls, libraries such as jose, and keys that reach the code through a framework are not in the grid. The counts follow the grid and are not rates.
- The unit is one operation and the horizon is eight operations in one process. A key made once per call of `main` is in "the caller decides": if a key per batch or per session counts as ephemeral, those 20 files are ephemeral. A key that stays reachable and is never used again counts as ephemeral; a key read from a file or the environment is static over the eight, and a file or a variable that changes between calls, or between deployments, is outside the test. NIST's definitions speak of what a key is generated for; the lab measures what it was used for.
- "The caller decides" comes from three ways of calling `main` and two callers. Other callers exist: two messages per call would give four keys for eight operations, and loading the module again for every call would make a new key of every key "made once". The labels ephemeral and static mean "in every run we made", not "for every possible caller".
- M2s, M2u and M3 are rules applied to facts recorded in `manifest.json`, not a tool. M3 was written after the grid was designed and changed after the measurements, by the same people; its 0 wrong says the rule holds on these 216 files, not that a tool which implements it would. It reads more than one function: the fixed salt and the master secret of the HKDF files are module-level values.
- The TLS case ran one implementation, Node.js 26.12.1 with OpenSSL 3.5.9, against itself on the loopback interface. The replayed ClientHello stops after the ServerHello: the relay does not hold the private key of the client share, so no replay finished a handshake.
- At the top of its output cdxgen prints an environment audit that names a variable of its own image. It is not about this lab.

### Changed after a review

The first version of this lab, on this branch at commit `1ba957b`, called `main` only once, with the eight messages, and labelled 180 files static. Two rounds of review on the same day showed that 36 of those depend on the caller: called with one message at a time, a file that makes a key once per call of `main` uses eight keys, not one, and with the calls at once so does a `Map` under one fixed name. The first version also keyed the per-message `Map` by the position of a message in its batch, counted every definite answer for a caller-decided file as wrong, hashed a hybrid TLS share whole, and had the loop clause in M3. This version runs every file three ways, counts messages in the module, reports caller-decided files apart, compares TLS shares by part, and adds the second oracle and the extra scans. The numbers of the first version are not comparable with these.

## Credits

The suggestion this lab tests, a `lifetime` value on the key entry and the caveat that code scope is not lifetime, is [Mehrn0ush](https://github.com/Mehrn0ush)'s, in [Discussion 1260](https://github.com/CycloneDX/specification/discussions/1260), where [Steve Springett](https://github.com/stevespringett), who leads the project, asked for suggestions. The questions that led to key entries in cdxgen came from a reader of note 011, [Riaan Gouws](https://www.linkedin.com/in/riaangouws/) (note 015). The tests are ours; the suggestion and the questions are theirs.

[cdxgen](https://github.com/cdxgen/cdxgen) is an OWASP Foundation project, written by Prabhu Subramanian and its contributors, under the Apache 2.0 license; the key entries and their `keyScope` and `keyOrigin` properties are from its pull request 4922. The CBOM format is part of [OWASP CycloneDX](https://cyclonedx.org/capabilities/cbom/), published as ECMA-424. The definitions of static and ephemeral keys are NIST's ([SP 800-56A Rev. 3](https://csrc.nist.gov/pubs/sp/800/56/a/r3/final), [SP 800-57 Part 1 Rev. 5](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)). TLS 1.3 is [RFC 9846](https://www.rfc-editor.org/rfc/rfc9846), by E. Rescorla; the layout of the hybrid key share is from [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024), by K. Kwiatkowski, P. Kampanakis, B. E. Westerbaan and D. Stebila (the IETF draft draft-ietf-tls-ecdhe-mlkem until August 2026). [Node.js](https://nodejs.org/) and [OpenSSL](https://www.openssl.org/), which run the files, are by their contributors, under the MIT license and the Apache 2.0 license. None of them is ours. The files of `cases/`, the scripts and the tables are.
