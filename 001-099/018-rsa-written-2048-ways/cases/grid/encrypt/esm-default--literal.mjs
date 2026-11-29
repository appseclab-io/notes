import crypto from 'node:crypto';

// Encrypt with RSA: OAEP and SHA-256. ES module, default import. The control: written in the call.
export function run({ publicKey, secret }) {
  return crypto.publicEncrypt({ key: publicKey, oaepHash: 'sha256' }, secret);
}
