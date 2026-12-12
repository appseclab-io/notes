<!-- Posted 7 Dec 2026 as cdxgen issue 5015, with an "AI use" section (ai-copilot). -->

**Title:** CBOM (JavaScript): X25519 and Ed25519 keys made from a name that is not a literal leave no entry, and their entries never have `ellipticCurve`

### What happens

With `--include-crypto`, two Node.js files that make the same three keys:

```js
// literal.js
const crypto = require('node:crypto');
crypto.generateKeyPairSync('x25519');
crypto.generateKeyPairSync('ed25519');
crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
```

```js
// from-setting.js
const crypto = require('node:crypto');
const settings = require('./settings.json'); // { "sig": "ed25519", "curve": "prime256v1" }
function kexName() { return 'x25519'; }
crypto.generateKeyPairSync(kexName());
crypto.generateKeyPairSync(settings.sig);
crypto.generateKeyPairSync('ec', { namedCurve: settings.curve });
```

Algorithm entries in the CBOM (13.9.0 and master `cdb9f7a` give the same shape):

| Entry | `ellipticCurve` | Source locations |
| --- | --- | --- |
| `ECDSA-P256` | `nist/P-256` | literal.js:4 |
| `ECDSA` | none | from-setting.js:6 |
| `Ed25519` | none | literal.js:3 |
| `x25519` | none | literal.js:2 |

1. In `from-setting.js` the P-256 key is still listed, as `ECDSA` with no curve. The X25519 and Ed25519 keys are not listed at all: for `generateKeyPairSync(type)` the curve is the algorithm, so when the name cannot be resolved the use leaves the CBOM.
2. `x25519` and `Ed25519` never have `ellipticCurve`, though the CycloneDX cryptography registry has `other/Curve25519` and `other/Ed25519` (and `other/Curve448`, `other/Ed448`). A policy that reads `ellipticCurve` to find 256-bit curves finds P-256 and secp256k1, and neither of these.

### Why it matters

Since the NSA advisory of 2 December, people are being asked where they use 256-bit curves. A CBOM that drops X25519 and Ed25519 when the name comes from a setting, and never puts them in the curve field, cannot answer that.

### Measured on a larger grid

Eight curves (P-256, P-384, P-521, secp256k1, X25519, X448, Ed25519, Ed448), five Node.js calls, each name written 16 ways, 304 files, each run before the scan. In 8 of the 16 ways (a template with the size as a number, one of two names by a flag, a parameter default, a function's return, a JSON file, another module, a class field, a list index) the curve is lost on master: Weierstrass curves become an entry with no curve, and the X25519, X448, Ed25519 and Ed448 uses leave the CBOM. Lab: <link when public>.

### Also seen

- A JWK file (`{"kty":"OKP","crv":"Ed25519",...}` or `{"kty":"EC","crv":"P-256",...}`) gets no entry; `crv` names the curve.
- On master, the entry of a PEM private key links to no algorithm, while the public key and certificate of the same key get `ECDSA-P256` with `nist/P-256`.

### To reproduce

`upstream/cdxgen/repro/` in the lab: `sh run.sh /path/to/cdxgen-checkout`. cdxgen 13.9.0 image (arm64) and master `cdb9f7a`, Node.js 26.12.1, network off.
