import crypto from 'node:crypto';

// Sign with RSA through WebCrypto: RSA-PSS. ES module, default import of the module. The object spread from a base.
const BASE = { name: 'RSA-PSS' };

export function run({ signingKey, data }) {
  return crypto.subtle.sign({ ...BASE, saltLength: 32 }, signingKey, data);
}
