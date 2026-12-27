import { generateKeyPairSync } from 'node:crypto';

// Make an SLH-DSA key pair. TypeScript, the function imported by name. The name in a field of the class.
class KeyMaker {
  type: string;

  constructor() {
    this.type = 'slh-dsa-shake-128s';
  }

  run() {
    return generateKeyPairSync(this.type);
  }
}

export function run(...args: unknown[]) {
  return new KeyMaker().run(...args);
}
