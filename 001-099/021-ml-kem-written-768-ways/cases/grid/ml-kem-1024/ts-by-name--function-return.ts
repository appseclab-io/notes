import { generateKeyPairSync } from 'node:crypto';

// Make an ML-KEM key pair. TypeScript, the function imported by name. The name returned by a function of the file.
function kemName() {
  return 'ml-kem-1024';
}

export function run() {
  return generateKeyPairSync(kemName());
}
