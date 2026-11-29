import * as crypto from 'node:crypto';

// Encrypt with RSA: OAEP and SHA-256. ES module, namespace import. The options returned by a function.
function sealOptions(key) {
  return { key, oaepHash: 'sha256' };
}

export function run({ publicKey, secret }) {
  return crypto.publicEncrypt(sealOptions(publicKey), secret);
}
