import * as crypto from 'node:crypto';

// Make an RSA key pair of 3,072 bits. ES module, namespace import. The name in a parameter with a default value.
export function run(_input, type = 'rsa') {
  return crypto.generateKeyPairSync(type, { modulusLength: 3072 });
}
