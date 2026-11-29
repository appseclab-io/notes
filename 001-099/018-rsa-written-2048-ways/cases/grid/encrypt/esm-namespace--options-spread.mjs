import * as crypto from 'node:crypto';

// Encrypt with RSA: OAEP and SHA-256. ES module, namespace import. The options spread from defaults.
const BASE = { oaepHash: 'sha256' };

export function run({ publicKey, secret }) {
  return crypto.publicEncrypt({ ...BASE, key: publicKey }, secret);
}
