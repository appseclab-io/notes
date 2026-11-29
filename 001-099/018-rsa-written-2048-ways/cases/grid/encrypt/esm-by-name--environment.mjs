import { publicEncrypt } from 'node:crypto';

// Encrypt with RSA: OAEP and SHA-256. ES module, the function imported by name. The name from an environment variable, with a default.
export function run({ publicKey, secret }) {
  return publicEncrypt({ key: publicKey, oaepHash: process.env.OAEP_HASH || 'sha256' }, secret);
}
