import * as crypto from 'node:crypto';

// Make an RSA key pair of 3,072 bits. ES module, namespace import. One of two names, both RSA.
export function run(_input, other) {
  return crypto.generateKeyPairSync(other ? 'rsa-pss' : 'rsa', { modulusLength: 3072 });
}
