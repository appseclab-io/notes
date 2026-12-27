import * as crypto from 'node:crypto';

// Make an SLH-DSA key pair. ES module, namespace import. The name from an environment variable the run sets. The default in the code is another level.
export function run() {
  return crypto.generateKeyPairSync(process.env.SIGNATURE_ALGORITHM || 'slh-dsa-shake-192s');
}
