import * as crypto from 'node:crypto';

// Make an RSA key pair of 3,072 bits. ES module, namespace import. The control: written in the call.
export function run() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
}
