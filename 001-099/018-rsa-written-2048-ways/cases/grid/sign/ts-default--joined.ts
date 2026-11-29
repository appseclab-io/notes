import crypto from 'node:crypto';
import type { KeyObject } from 'node:crypto';

// Sign with RSA: PKCS #1 v1.5 and SHA-256. TypeScript, default import, with types. The name as two strings joined with +.
export function run({ privateKey, data }: { privateKey: KeyObject; data: Buffer }) {
  return crypto.createSign('RSA-' + 'SHA256').update(data).sign(privateKey);
}
