import * as crypto from 'node:crypto';
import type { KeyObject } from 'node:crypto';

// Sign with RSA: PKCS #1 v1.5 and SHA-256. TypeScript, namespace import, with types. The control: written in the call.
export function run({ privateKey, data }: { privateKey: KeyObject; data: Buffer }) {
  return crypto.createSign('RSA-SHA256').update(data).sign(privateKey);
}
