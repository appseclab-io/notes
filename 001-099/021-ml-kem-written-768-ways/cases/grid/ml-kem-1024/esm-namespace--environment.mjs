import * as crypto from 'node:crypto';

// Make an ML-KEM key pair. ES module, namespace import. The name from an environment variable the run does not set, with the same name as the default.
export function run() {
  return crypto.generateKeyPairSync(process.env.KEM_ALGORITHM || 'ml-kem-1024');
}
