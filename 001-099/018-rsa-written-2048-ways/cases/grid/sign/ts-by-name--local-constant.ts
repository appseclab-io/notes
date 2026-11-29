import { createSign } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

// Sign with RSA: PKCS #1 v1.5 and SHA-256. TypeScript, the function imported by name, with types. The name in a constant inside the function.
export function run({ privateKey, data }: { privateKey: KeyObject; data: Buffer }) {
  const algorithm = 'RSA-SHA256';
  return createSign(algorithm).update(data).sign(privateKey);
}
