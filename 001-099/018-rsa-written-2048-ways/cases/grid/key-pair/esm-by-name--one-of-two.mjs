import { generateKeyPairSync } from 'node:crypto';

// Make an RSA key pair of 3,072 bits. ES module, the function imported by name. One of two names, both RSA.
export function run(_input, other) {
  return generateKeyPairSync(other ? 'rsa-pss' : 'rsa', { modulusLength: 3072 });
}
