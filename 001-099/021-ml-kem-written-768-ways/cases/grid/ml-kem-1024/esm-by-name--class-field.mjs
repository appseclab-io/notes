import { generateKeyPairSync } from 'node:crypto';

// Make an ML-KEM key pair. ES module, the function imported by name. The name in a field of the class.
class KeyMaker {
  constructor() {
    this.type = 'ml-kem-1024';
  }

  run() {
    return generateKeyPairSync(this.type);
  }
}

export function run(...args) {
  return new KeyMaker().run(...args);
}
