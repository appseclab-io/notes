import { publicEncrypt } from 'node:crypto';

// Encrypt with RSA: OAEP and SHA-256. ES module, the function imported by name. The name in a variable set on another line.
export function run({ publicKey, secret }) {
  let hash;
  hash = 'sha256';
  return publicEncrypt({ key: publicKey, oaepHash: hash }, secret);
}
