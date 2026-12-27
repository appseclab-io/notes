import * as crypto from 'node:crypto';

// Make an SLH-DSA key pair. ES module, namespace import. The name as an item of a list of the file, by its index.
const SIGNATURES = ['slh-dsa-shake-128s', 'slh-dsa-shake-192s', 'slh-dsa-shake-256s'];

export function run() {
  return crypto.generateKeyPairSync(SIGNATURES[2]);
}
