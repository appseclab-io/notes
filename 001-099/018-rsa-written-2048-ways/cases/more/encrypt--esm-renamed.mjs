import { publicEncrypt as seal } from 'node:crypto';

// Encrypt with RSA: OAEP and SHA-256. ES module, the function imported under another name. The control: written in the call.
export function run({ publicKey, secret }) {
  return seal({ key: publicKey, oaepHash: 'sha256' }, secret);
}
