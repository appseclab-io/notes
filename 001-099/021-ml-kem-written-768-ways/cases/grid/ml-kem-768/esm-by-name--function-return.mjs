import { generateKeyPairSync } from 'node:crypto';

// Make an ML-KEM key pair. ES module, the function imported by name. The name returned by a function of the file.
function kemName() {
  return 'ml-kem-768';
}

export function run() {
  return generateKeyPairSync(kemName());
}
