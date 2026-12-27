import * as crypto from 'node:crypto';

// Make an SLH-DSA key pair. ES module, namespace import. The name from an environment variable the run does not set, with the same name as the default.
export function run() {
  return crypto.generateKeyPairSync(process.env.SIGNATURE_ALGORITHM || 'slh-dsa-shake-192f');
}
