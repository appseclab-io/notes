import { publicEncrypt } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

// Encrypt with RSA: OAEP and SHA-256. TypeScript, the function imported by name, with types. The options returned by a function.
function sealOptions(key) {
  return { key, oaepHash: 'sha256' };
}

export function run({ publicKey, secret }: { publicKey: KeyObject; secret: Buffer }) {
  return publicEncrypt(sealOptions(publicKey), secret);
}
