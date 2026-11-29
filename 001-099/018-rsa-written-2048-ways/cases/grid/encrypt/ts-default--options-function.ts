import crypto from 'node:crypto';
import type { KeyObject } from 'node:crypto';

// Encrypt with RSA: OAEP and SHA-256. TypeScript, default import, with types. The options returned by a function.
function sealOptions(key) {
  return { key, oaepHash: 'sha256' };
}

export function run({ publicKey, secret }: { publicKey: KeyObject; secret: Buffer }) {
  return crypto.publicEncrypt(sealOptions(publicKey), secret);
}
