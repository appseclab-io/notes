import { generateKeyPairSync } from 'node:crypto';

// Make an ML-KEM key pair. TypeScript, the function imported by name. The name in a field of the class.
class KeyMaker {
  type: string;

  constructor() {
    this.type = 'ml-kem-1024';
  }

  run() {
    return generateKeyPairSync(this.type);
  }
}

export function run(...args: unknown[]) {
  return new KeyMaker().run(...args);
}
