import crypto from 'node:crypto';

// Make an ML-KEM key pair. ES module, default import. The name in a field of the class.
class KeyMaker {
  constructor() {
    this.type = 'ml-kem-1024';
  }

  run() {
    return crypto.generateKeyPairSync(this.type);
  }
}

export function run(...args) {
  return new KeyMaker().run(...args);
}
