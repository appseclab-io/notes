import { publicEncrypt } from 'node:crypto';

// Encrypt with RSA: OAEP and SHA-256. ES module, the function imported by name. The control: written in the call.
export function run({ publicKey, secret }) {
  return publicEncrypt({ key: publicKey, oaepHash: 'sha256' }, secret);
}
