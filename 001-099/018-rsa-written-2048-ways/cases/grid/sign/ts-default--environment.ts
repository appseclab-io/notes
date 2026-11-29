import crypto from 'node:crypto';
import type { KeyObject } from 'node:crypto';

// Sign with RSA: PKCS #1 v1.5 and SHA-256. TypeScript, default import, with types. The name from an environment variable, with a default.
export function run({ privateKey, data }: { privateKey: KeyObject; data: Buffer }) {
  return crypto.createSign(process.env.SIGNATURE || 'RSA-SHA256').update(data).sign(privateKey);
}
