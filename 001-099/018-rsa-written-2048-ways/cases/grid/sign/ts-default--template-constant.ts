import crypto from 'node:crypto';
import type { KeyObject } from 'node:crypto';

// Sign with RSA: PKCS #1 v1.5 and SHA-256. TypeScript, default import, with types. The name in a template literal with a constant inside.
export function run({ privateKey, data }: { privateKey: KeyObject; data: Buffer }) {
  const bits = 256;
  return crypto.createSign(`RSA-SHA${bits}`).update(data).sign(privateKey);
}
