import { generateKeyPairSync } from 'node:crypto';

// Make an ML-KEM key pair. TypeScript, the function imported by name. The name as two strings joined with +.
export function run() {
  return generateKeyPairSync('ml-kem-' + '1024');
}
