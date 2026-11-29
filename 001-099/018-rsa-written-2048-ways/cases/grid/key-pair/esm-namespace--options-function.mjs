import * as crypto from 'node:crypto';

// Make an RSA key pair of 3,072 bits. ES module, namespace import. The options returned by a function.
function keyOptions() {
  return { modulusLength: 3072 };
}

export function run() {
  return crypto.generateKeyPairSync('rsa', keyOptions());
}
