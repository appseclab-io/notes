import { generateKeyPairSync } from 'node:crypto';

// Make an ML-KEM key pair. TypeScript, the function imported by name. The name in a constant of the file.
const KEM = 'ml-kem-1024';

export function run() {
  return generateKeyPairSync(KEM);
}
