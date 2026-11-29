import { createSign } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

// Sign with RSA: PKCS #1 v1.5 and SHA-256. TypeScript, the function imported by name, with types. The name in a field of the class.
class Signer {
  algorithm: string;

  constructor() {
    this.algorithm = 'RSA-SHA256';
  }

  run({ privateKey, data }: { privateKey: KeyObject; data: Buffer }) {
    return createSign(this.algorithm).update(data).sign(privateKey);
  }
}

export function run(...args: unknown[]) {
  return new Signer().run(...args);
}
