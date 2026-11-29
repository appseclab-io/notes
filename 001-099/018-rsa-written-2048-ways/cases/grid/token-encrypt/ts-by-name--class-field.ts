import { CompactEncrypt } from 'jose';
import type { KeyObject } from 'node:crypto';

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. TypeScript, the class imported by name, with types. The name in a field of the class.
class Sealer {
  algorithm: string;

  constructor() {
    this.algorithm = 'RSA-OAEP-256';
  }

  run({ publicKey, secret }: { publicKey: KeyObject; secret: Uint8Array }) {
    return new CompactEncrypt(secret).setProtectedHeader({ alg: this.algorithm, enc: 'A256GCM' }).encrypt(publicKey);
  }
}

export function run(...args: unknown[]) {
  return new Sealer().run(...args);
}
