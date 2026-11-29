import { publicEncrypt } from 'node:crypto';

// Encrypt with RSA: OAEP and SHA-256. ES module, the function imported by name. One of two names, both RSA.
export function run({ publicKey, secret }, other) {
  return publicEncrypt({ key: publicKey, oaepHash: other ? 'sha512' : 'sha256' }, secret);
}
