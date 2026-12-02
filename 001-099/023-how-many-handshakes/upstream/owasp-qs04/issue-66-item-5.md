# Issue 66, How to Prevent item 5: scope from the wire

A proposal for [OWASP/quantum-security-project issue 66](https://github.com/OWASP/quantum-security-project/issues/66), written from this lab. A draft: nothing posted, and the issue is not edited. The text of item 5 quoted below is the issue as read on 2 December 2026, last updated 1 December 2026, 22:44 UTC.

It comes from a question that [Riaan Gouws](https://www.linkedin.com/in/riaangouws/) asked on LinkedIn on 1 December 2026: does the proposal say how many handshakes a scope check should sample? It does not. He also proposed that the scope of a key whose share crosses the wire be one connection by default, with anything longer a finding.

## Two changes to the text of item 5

**1. Add "one connection" to the values of scope.** Today:

> and its scope, meaning how long the value lives (one call, one process, or beyond the process).

Proposed:

> and its scope, meaning how long the value lives (one connection, one call, one process, or beyond the process).

**2. Say what the check from the wire expects, what it compares, and how many handshakes it needs.** Today:

> Where a key-agreement share crosses the wire, scope can also be checked from outside: TLS 1.3 forbids reusing a key share across connections but requires peers to accept reuse (RFC 9846, section 4.3.8), so a repeated share never fails a handshake and shows up only when shares from different handshakes are compared.

Proposed:

> Where a key-agreement share crosses the wire, its expected scope is one connection, and anything longer is a finding. It can be checked from outside: TLS 1.3 forbids reusing a key share across connections but requires peers to accept reuse (RFC 9846, section 4.3.8), so a repeated share never fails a handshake and shows up only when the keys behind shares from different handshakes are compared. The check compares the key each share stands for, not its bytes, and a hybrid share part by part: one X25519 key can be written as 16 different byte strings that give every peer the same shared secret (RFC 7748, sections 5 and 7), and a server's ML-KEM ciphertext is new in every handshake even when its X25519 key repeats (RFC 10024). It needs at least three handshakes with the same endpoint, with the first and the third no further apart than the shortest reuse it means to rule out: two handshakes can fall on either side of a key change, and three within one window cannot, as long as the endpoint holds one key at a time (an address served by several keys at once needs more handshakes than keys). The result states how many handshakes were compared and over what span. A clean result bounds reuse in time only: a key changed every few connections can stay hidden behind other clients' handshakes.

## What the lab measured

An endpoint built to reuse its key share by a known rule (every K handshakes, at fixed boundaries every T ms, or for T ms from first use), on the server side and the client side, in X25519 and X25519MLKEM768: 1,680 runs of eight observed handshakes, most of them with other handshakes in between that the observer did not see. For n from 2 to 8, the first n observed handshakes of each run were checked, 11,760 checks in all (nested: the check for n uses the first n handshakes of its run). Comparing keys part by part, the check agreed with the endpoint's own log in all 11,760, with no error either way.

- Wherever the sampling rule guarantees a catch, the check caught the reuse: 2,892 of 2,892 checks counted in handshakes, and 2,991 of 2,991 counted in time where three consecutive handshakes fell within one window.
- Two handshakes can always miss: at any spacing, some phases of the key changes put them on either side of one, and in the grid they missed in 55 of the 56 settings where the key changes. Handshakes a window and a half apart never caught it, at any number up to eight.
- A key changed every K connections, with K − 1 or more other connections between every two consecutive observed ones, was never caught at any number.
- Comparing whole key_exchange values missed every server-side reuse in X25519MLKEM768: 3,448 of 3,448 checks.
- With the endpoint writing its one X25519 key a different way at each handshake, comparing bytes part by part missed 240 of 320 checks with reuse (it saw only the client's repeated ML-KEM key), and comparing keys caught all 320, with no false alarm in 128 checks without reuse. The handshakes all finished: the peer took every form. The review of AppSecLab's lab 024 found this gap and showed that OpenSSL derives one secret from all 16 forms.
- Ten TLS 1.3 stacks (OpenSSL, GnuTLS, Go, Java, Erlang, Botan, NSS, wolfSSL and Mbed TLS from Ubuntu 26.04.1 packages, and rustls from crates.io), every pair, 32 connections each: no key repeated across connections. Every stack that could negotiate the group finished the handshake when the share repeated, as RFC 9846 requires of a receiver.

The lab is reproducible: one script, Docker, the network off.

## Grounding

- RFC 9846, section 4.3.8: "Clients and Servers MUST NOT reuse a key share for multiple connections. Because [RFC8446] permitted reuse, receiving implementations MUST permit reuse by the peer in order to prevent interoperability issues."
- RFC 9846, section 4.3.9: in psk_ke mode, "the server MUST NOT supply a "key_share" value". A resumed connection in that mode carries no server share to compare, so the check counts it as no sample.
- RFC 9954, section 3.2: one ClientHello may carry the same key_exchange value for the same algorithm in several entries. The check counts only reuse across connections.
- RFC 10024, sections 4.1 and 4.2: the layout of the X25519MLKEM768 shares (ML-KEM part first, then X25519) and of the two other hybrid groups (curve first). Section 4.2 has the server run the encapsulation key check of FIPS 203, section 7.2, which refuses an encapsulation key written any other way than the one FIPS 203 encodes.
- RFC 7748, section 5: "implementations of X25519 (but not X448) MUST mask the most significant bit in the final byte", and "Implementations MUST accept non-canonical values and process them as if they had been reduced modulo the field prime." The scalar is a multiple of the cofactor, so adding a point of small order changes no shared secret. Section 7: "for each public key, there are several publicly computable public keys that are equivalent to it, i.e., they produce the same shared secrets." That gives 16 byte strings for one X25519 key and 4 for one X448 key.
- RFC 9846, section 7.4.2: for the NIST curves the shared secret is the x-coordinate, so a point and its negative are one key for a key exchange.
- The sampling rule is arithmetic, checked by brute force in `analysis/rule_check.py` of this lab, for windows of up to 19 handshakes and 9 probes, and for windows of time.
