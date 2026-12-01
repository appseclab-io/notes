import * as crypto from 'node:crypto';

// Make an ML-KEM key pair. ES module, namespace import. The name in a parameter with a default value.
export function run(_input, type = 'ml-kem-1024') {
  return crypto.generateKeyPairSync(type);
}
