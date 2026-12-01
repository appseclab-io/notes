import * as crypto from 'node:crypto';

// Make an ML-KEM key pair. ES module, namespace import. The name returned by a function of the file.
function kemName() {
  return 'ml-kem-1024';
}

export function run() {
  return crypto.generateKeyPairSync(kemName());
}
