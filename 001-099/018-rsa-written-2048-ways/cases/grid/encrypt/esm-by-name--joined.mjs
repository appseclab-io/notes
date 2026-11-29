import { publicEncrypt } from 'node:crypto';

// Encrypt with RSA: OAEP and SHA-256. ES module, the function imported by name. The name as two strings joined with +.
export function run({ publicKey, secret }) {
  return publicEncrypt({ key: publicKey, oaepHash: 'sha' + '256' }, secret);
}
