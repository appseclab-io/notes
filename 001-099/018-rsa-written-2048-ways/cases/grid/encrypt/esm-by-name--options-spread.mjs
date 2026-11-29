import { publicEncrypt } from 'node:crypto';

// Encrypt with RSA: OAEP and SHA-256. ES module, the function imported by name. The options spread from defaults.
const BASE = { oaepHash: 'sha256' };

export function run({ publicKey, secret }) {
  return publicEncrypt({ ...BASE, key: publicKey }, secret);
}
