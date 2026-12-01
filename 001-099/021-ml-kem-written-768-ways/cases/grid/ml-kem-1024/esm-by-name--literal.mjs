import { generateKeyPairSync } from 'node:crypto';

// Make an ML-KEM key pair. ES module, the function imported by name. The control: the name written in the call.
export function run() {
  return generateKeyPairSync('ml-kem-1024');
}
