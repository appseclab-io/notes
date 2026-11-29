import * as crypto from 'node:crypto';

// Encrypt with RSA: OAEP and SHA-256. ES module, namespace import. The name in a property of an object of the file.
const settings = { oaepHash: 'sha256' };

export function run({ publicKey, secret }) {
  return crypto.publicEncrypt({ key: publicKey, oaepHash: settings.oaepHash }, secret);
}
