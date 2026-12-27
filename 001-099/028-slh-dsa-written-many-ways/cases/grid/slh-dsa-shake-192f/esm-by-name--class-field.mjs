import { generateKeyPairSync } from 'node:crypto';

// Make an SLH-DSA key pair. ES module, the function imported by name. The name in a field of the class.
class KeyMaker {
  constructor() {
    this.type = 'slh-dsa-shake-192f';
  }

  run() {
    return generateKeyPairSync(this.type);
  }
}

export function run(...args) {
  return new KeyMaker().run(...args);
}
