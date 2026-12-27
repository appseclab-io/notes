import * as crypto from 'node:crypto';

// Make an SLH-DSA key pair. ES module, namespace import. The name in a field of the class.
class KeyMaker {
  constructor() {
    this.type = 'slh-dsa-shake-256f';
  }

  run() {
    return crypto.generateKeyPairSync(this.type);
  }
}

export function run(...args) {
  return new KeyMaker().run(...args);
}
