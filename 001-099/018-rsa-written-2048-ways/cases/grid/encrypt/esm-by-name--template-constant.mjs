import { publicEncrypt } from 'node:crypto';

// Encrypt with RSA: OAEP and SHA-256. ES module, the function imported by name. The name in a template literal with a constant inside.
export function run({ publicKey, secret }) {
  const bits = 256;
  return publicEncrypt({ key: publicKey, oaepHash: `sha${bits}` }, secret);
}
