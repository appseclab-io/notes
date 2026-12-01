import crypto from 'node:crypto';

// Make an ML-KEM key pair. TypeScript, default import. The name in a field of the class.
class KeyMaker {
  type: string;

  constructor() {
    this.type = 'ml-kem-768';
  }

  run() {
    return crypto.generateKeyPairSync(this.type);
  }
}

export function run(...args: unknown[]) {
  return new KeyMaker().run(...args);
}
