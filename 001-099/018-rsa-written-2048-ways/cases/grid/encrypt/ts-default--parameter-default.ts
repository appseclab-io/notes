import crypto from 'node:crypto';
import type { KeyObject } from 'node:crypto';

// Encrypt with RSA: OAEP and SHA-256. TypeScript, default import, with types. The name in a parameter with a default value.
export function run({ publicKey, secret }: { publicKey: KeyObject; secret: Buffer }, hash = 'sha256') {
  return crypto.publicEncrypt({ key: publicKey, oaepHash: hash }, secret);
}
