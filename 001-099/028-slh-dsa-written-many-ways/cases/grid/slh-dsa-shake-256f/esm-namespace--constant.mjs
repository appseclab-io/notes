import * as crypto from 'node:crypto';

// Make an SLH-DSA key pair. ES module, namespace import. The name in a constant of the file.
const SIGNATURE = 'slh-dsa-shake-256f';

export function run() {
  return crypto.generateKeyPairSync(SIGNATURE);
}
