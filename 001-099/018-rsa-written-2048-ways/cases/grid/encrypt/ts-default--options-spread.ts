import crypto from 'node:crypto';
import type { KeyObject } from 'node:crypto';

// Encrypt with RSA: OAEP and SHA-256. TypeScript, default import, with types. The options spread from defaults.
const BASE = { oaepHash: 'sha256' };

export function run({ publicKey, secret }: { publicKey: KeyObject; secret: Buffer }) {
  return crypto.publicEncrypt({ ...BASE, key: publicKey }, secret);
}
