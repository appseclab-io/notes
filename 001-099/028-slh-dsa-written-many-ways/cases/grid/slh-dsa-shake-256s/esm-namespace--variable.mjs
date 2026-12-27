import * as crypto from 'node:crypto';

// Make an SLH-DSA key pair. ES module, namespace import. The name in a variable set on another line.
export function run() {
  let type;
  type = 'slh-dsa-shake-256s';
  return crypto.generateKeyPairSync(type);
}
