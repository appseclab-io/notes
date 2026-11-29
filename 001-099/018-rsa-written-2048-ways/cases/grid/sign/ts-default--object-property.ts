import crypto from 'node:crypto';
import type { KeyObject } from 'node:crypto';

// Sign with RSA: PKCS #1 v1.5 and SHA-256. TypeScript, default import, with types. The name in a property of an object of the file.
const settings = { signature: 'RSA-SHA256' };

export function run({ privateKey, data }: { privateKey: KeyObject; data: Buffer }) {
  return crypto.createSign(settings.signature).update(data).sign(privateKey);
}
