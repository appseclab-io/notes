import * as crypto from 'node:crypto';

// Encrypt with RSA: OAEP and SHA-256. ES module, namespace import. The name in a parameter with a default value.
export function run({ publicKey, secret }, hash = 'sha256') {
  return crypto.publicEncrypt({ key: publicKey, oaepHash: hash }, secret);
}
