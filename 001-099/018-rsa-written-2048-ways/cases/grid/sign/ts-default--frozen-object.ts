import crypto from 'node:crypto';
import type { KeyObject } from 'node:crypto';

// Sign with RSA: PKCS #1 v1.5 and SHA-256. TypeScript, default import, with types. The name in a property of a frozen object.
const settings = Object.freeze({ signature: 'RSA-SHA256' });

export function run({ privateKey, data }: { privateKey: KeyObject; data: Buffer }) {
  return crypto.createSign(settings.signature).update(data).sign(privateKey);
}
