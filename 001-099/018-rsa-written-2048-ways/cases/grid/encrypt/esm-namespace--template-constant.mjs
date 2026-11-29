import * as crypto from 'node:crypto';

// Encrypt with RSA: OAEP and SHA-256. ES module, namespace import. The name in a template literal with a constant inside.
export function run({ publicKey, secret }) {
  const bits = 256;
  return crypto.publicEncrypt({ key: publicKey, oaepHash: `sha${bits}` }, secret);
}
