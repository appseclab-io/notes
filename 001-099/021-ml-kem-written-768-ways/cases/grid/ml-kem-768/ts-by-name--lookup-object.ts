import { generateKeyPairSync } from 'node:crypto';

// Make an ML-KEM key pair. TypeScript, the function imported by name. The name looked up in an object of the file, by its NIST category.
const KEM_BY_CATEGORY = { 1: 'ml-kem-512', 3: 'ml-kem-768', 5: 'ml-kem-1024' };

export function run() {
  return generateKeyPairSync(KEM_BY_CATEGORY[3]);
}
