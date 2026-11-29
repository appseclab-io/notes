import { publicEncrypt } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

// Encrypt with RSA: OAEP and SHA-256. TypeScript, the function imported by name, with types. The name in a field of the class.
class Vault {
  hash: string;

  constructor() {
    this.hash = 'sha256';
  }

  run({ publicKey, secret }: { publicKey: KeyObject; secret: Buffer }) {
    return publicEncrypt({ key: publicKey, oaepHash: this.hash }, secret);
  }
}

export function run(...args: unknown[]) {
  return new Vault().run(...args);
}
