import crypto from 'node:crypto';
import type { KeyObject } from 'node:crypto';

// Encrypt with RSA: OAEP and SHA-256. TypeScript, default import, with types. The options joined with Object.assign.
const BASE = { oaepHash: 'sha256' };

export function run({ publicKey, secret }: { publicKey: KeyObject; secret: Buffer }) {
  return crypto.publicEncrypt(Object.assign({ key: publicKey }, BASE), secret);
}
