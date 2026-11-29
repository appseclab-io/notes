import crypto from 'node:crypto';
import type { KeyObject } from 'node:crypto';

// Encrypt with RSA: OAEP and SHA-256. TypeScript, default import, with types. One of two names, both RSA.
export function run({ publicKey, secret }: { publicKey: KeyObject; secret: Buffer }, other?: boolean) {
  return crypto.publicEncrypt({ key: publicKey, oaepHash: other ? 'sha512' : 'sha256' }, secret);
}
