import * as crypto from 'node:crypto';

// Encrypt with RSA: OAEP and SHA-256. ES module, namespace import. One of two names, both RSA.
export function run({ publicKey, secret }, other) {
  return crypto.publicEncrypt({ key: publicKey, oaepHash: other ? 'sha512' : 'sha256' }, secret);
}
