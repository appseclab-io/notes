import * as crypto from 'node:crypto';

// Encrypt with RSA: OAEP and SHA-256. ES module, namespace import. The name in a constant of the file.
const OAEP_HASH = 'sha256';

export function run({ publicKey, secret }) {
  return crypto.publicEncrypt({ key: publicKey, oaepHash: OAEP_HASH }, secret);
}
