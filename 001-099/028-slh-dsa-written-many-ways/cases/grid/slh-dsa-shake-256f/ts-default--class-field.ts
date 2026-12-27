import crypto from 'node:crypto';

// Make an SLH-DSA key pair. TypeScript, default import. The name in a field of the class.
class KeyMaker {
  type: string;

  constructor() {
    this.type = 'slh-dsa-shake-256f';
  }

  run() {
    return crypto.generateKeyPairSync(this.type);
  }
}

export function run(...args: unknown[]) {
  return new KeyMaker().run(...args);
}
