import { generateKeyPairSync } from 'node:crypto';

// Make an RSA key pair of 3,072 bits. TypeScript, the function imported by name, with types. The options under a name.
export function run() {
  const options = { modulusLength: 3072 };
  return generateKeyPairSync('rsa', options);
}
