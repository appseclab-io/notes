import { subtle } from 'node:crypto';

// Sign with RSA through WebCrypto: RSA-PSS. ES module, subtle imported by name. The object spread from a base.
const BASE = { name: 'RSA-PSS' };

export function run({ signingKey, data }) {
  return subtle.sign({ ...BASE, saltLength: 32 }, signingKey, data);
}
