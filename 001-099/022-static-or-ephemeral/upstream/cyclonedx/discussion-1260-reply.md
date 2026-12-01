<!--
Draft reply for https://github.com/CycloneDX/specification/discussions/1260 (category Q&A), not posted.
It answers Mehrn0ush's reply of 1 Dec 2026 with the test promised in the thread. Every number comes from
../../results.txt (run of 1 Dec 2026). It reports measurements only: the suggested property and its values
are Mehrn0ush's, and the reply proposes no schema change of its own.
The lab link answers 404 until the lab is on a public branch of appseclab-io/notes: notes main keeps labs of
published notes only, so either the lab goes to main before its note, or the reply links a pushed branch, or the
last line waits. That is the founder's call.
-->

Thanks, @Mehrn0ush. I ran the test I offered.

216 small Node.js files: 9 ways to make a key (generated in a function, at module load, memoized, HKDF with a fresh or a fixed salt, unwrapped, file, environment, bytes from the caller) × 6 things done with it (dropped, module variable, returned, `Map`, closure, another module) × made once per operation or once per run × AES-256-GCM or X25519. Each file ran 8 operations, and the lifetime was measured as the number of distinct keys used (8 = ephemeral, 1 = static): 24 ephemeral, 180 static, 12 that depend on the caller.

cdxgen master (`2547b2e`, key entries from cdxgen/cdxgen#4922) wrote a key entry for all 216:

| Mapping | right | wrong | `unknown` |
| --- | --- | --- | --- |
| `keyScope`: module → static, call → ephemeral | 66 | 150 | 0 |
| the same, plus "stored or returned → static" | 158 | 58 | 0 |
| a value only where the source proves it | 154 | 0 | 62 |

- On the 48 keys made fresh, both rules get 24 of 48. The 48 form 24 pairs with the same `keyScope` and `keyOrigin` and opposite lifetimes: what decides is how often the callers run the code that makes the key.
- 20 of the 24 ephemeral keys are stored or returned (a `Map` keyed by message, a closure per message).
- Of the 62 `unknown`, 12 can only be `unknown` (key bytes from the caller, once per operation); the other 50 are keys that leave the function that makes them, so its callers decide.

TLS 1.3 on loopback (Node.js 26.12.1, OpenSSL 3.5.9): 8 handshakes, 8 distinct shares per side; a ClientHello sent again with the same share got a ServerHello twice (RFC 9846 §4.3.8 has receivers permit reuse).

Lab and raw results: https://github.com/appseclab-io/notes/tree/main/001-099/022-static-or-ephemeral
