import { createSign } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

// Sign with RSA: PKCS #1 v1.5 and SHA-256. TypeScript, the function imported by name, with types. The name as the first item of a list.
const ALLOWED = ['RSA-SHA256', 'RSA-SHA512'];

export function run({ privateKey, data }: { privateKey: KeyObject; data: Buffer }) {
  return createSign(ALLOWED[0]).update(data).sign(privateKey);
}
