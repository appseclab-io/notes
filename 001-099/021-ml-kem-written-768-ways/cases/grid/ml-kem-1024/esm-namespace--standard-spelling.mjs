import * as crypto from 'node:crypto';

// Make an ML-KEM key pair. ES module, namespace import. The name as the standard writes it, turned to lower case in the call.
export function run() {
  return crypto.generateKeyPairSync('ML-KEM-1024'.toLowerCase());
}
