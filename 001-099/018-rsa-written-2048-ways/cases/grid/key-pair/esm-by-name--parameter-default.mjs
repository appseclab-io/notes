import { generateKeyPairSync } from 'node:crypto';

// Make an RSA key pair of 3,072 bits. ES module, the function imported by name. The name in a parameter with a default value.
export function run(_input, type = 'rsa') {
  return generateKeyPairSync(type, { modulusLength: 3072 });
}
