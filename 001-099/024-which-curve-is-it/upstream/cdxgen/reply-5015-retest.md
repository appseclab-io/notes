<!-- Posted 10 Dec 2026 on cdxgen issue 5015 (retest of 5bec219); edited the same day: the base of the 349 was 154, not 133. -->

Thanks. I ran the whole grid on `5bec219` (the head of #5035). On the files the change is complete: 30 of 30 keys, public keys, certificates and JWKs now name their curve, up from 14. In code, 263 of 349 cases name the right curve, up from 154 (on the grid of 304 alone, 242 up from 133), and 12 of the 16 ways are now right in every case.

Three shapes outside the three you listed still lose the curve:

1. A class field set in the constructor (19 of 19 cases):

   ```js
   class Settings { constructor() { this.curve = 'prime256v1'; } }
   crypto.generateKeyPairSync('ec', { namedCurve: new Settings().curve });
   ```

   EC gives `ECDSA` with no curve, and X25519, X448, Ed25519 and Ed448 give no entry.

2. A parameter default when the call is WebCrypto (7 of 7; the same shape with `generateKeyPairSync` is right):

   ```js
   async function run(_input, curve = 'P-256') {
     return crypto.webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: curve }, true, ['sign', 'verify']);
   }
   ```

3. One of two names by a flag that is a parameter, not a constant (17 of 19). The run makes only one key, but either can be made, so I would expect both curves listed. Is that what you intend? Today EC gives `ECDSA` with no curve, and `generateKeyPairSync(fallback ? 'x25519' : 'ed448')` lists only `x25519`.

The 6 negative cases are still clean.

### AI use

`ai-copilot`. The retest and this text were written with an AI coding assistant (Claude) and reviewed by me. Every scan quoted here ran on my machine.
