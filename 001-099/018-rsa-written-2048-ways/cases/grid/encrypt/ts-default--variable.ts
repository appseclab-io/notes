import crypto from 'node:crypto';
import type { KeyObject } from 'node:crypto';

// Encrypt with RSA: OAEP and SHA-256. TypeScript, default import, with types. The name in a variable set on another line.
export function run({ publicKey, secret }: { publicKey: KeyObject; secret: Buffer }) {
  let hash;
  hash = 'sha256';
  return crypto.publicEncrypt({ key: publicKey, oaepHash: hash }, secret);
}
