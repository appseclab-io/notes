import * as crypto from 'node:crypto';

// Make an ML-KEM key pair. ES module, namespace import. The name from an environment variable the run sets. The default in the code is another level.
export function run() {
  return crypto.generateKeyPairSync(process.env.KEM_ALGORITHM || 'ml-kem-1024');
}
