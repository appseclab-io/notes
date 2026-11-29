import { generateKeyPairSync } from 'node:crypto';

// Make an RSA key pair of 3,072 bits. ES module, the function imported by name. The options under a name.
export function run() {
  const options = { modulusLength: 3072 };
  return generateKeyPairSync('rsa', options);
}
