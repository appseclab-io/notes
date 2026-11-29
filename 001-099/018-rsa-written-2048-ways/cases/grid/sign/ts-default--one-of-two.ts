import crypto from 'node:crypto';
import type { KeyObject } from 'node:crypto';

// Sign with RSA: PKCS #1 v1.5 and SHA-256. TypeScript, default import, with types. One of two names, both RSA.
export function run({ privateKey, data }: { privateKey: KeyObject; data: Buffer }, other?: boolean) {
  return crypto.createSign(other ? 'RSA-SHA512' : 'RSA-SHA256').update(data).sign(privateKey);
}
