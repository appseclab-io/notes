import * as crypto from 'node:crypto';

// Make an ML-KEM key pair. ES module, namespace import. The name in a template literal, with the level as a number.
export function run() {
  const level = 1024;
  return crypto.generateKeyPairSync(`ml-kem-${level}`);
}
