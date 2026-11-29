import { createSign } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

// Sign with RSA: PKCS #1 v1.5 and SHA-256. TypeScript, the function imported by name, with types. The name turned to lower case in the call.
export function run({ privateKey, data }: { privateKey: KeyObject; data: Buffer }) {
  return createSign('RSA-SHA256'.toLowerCase()).update(data).sign(privateKey);
}
