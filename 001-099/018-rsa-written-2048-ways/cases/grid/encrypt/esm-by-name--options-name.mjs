import { publicEncrypt } from 'node:crypto';

// Encrypt with RSA: OAEP and SHA-256. ES module, the function imported by name. The options under a name.
export function run({ publicKey, secret }) {
  const options = { key: publicKey, oaepHash: 'sha256' };
  return publicEncrypt(options, secret);
}
