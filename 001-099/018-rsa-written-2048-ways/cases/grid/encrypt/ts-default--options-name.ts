import crypto from 'node:crypto';
import type { KeyObject } from 'node:crypto';

// Encrypt with RSA: OAEP and SHA-256. TypeScript, default import, with types. The options under a name.
export function run({ publicKey, secret }: { publicKey: KeyObject; secret: Buffer }) {
  const options = { key: publicKey, oaepHash: 'sha256' };
  return crypto.publicEncrypt(options, secret);
}
