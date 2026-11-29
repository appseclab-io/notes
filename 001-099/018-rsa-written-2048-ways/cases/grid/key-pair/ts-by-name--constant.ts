import { generateKeyPairSync } from 'node:crypto';

// Make an RSA key pair of 3,072 bits. TypeScript, the function imported by name, with types. The name in a constant of the file.
const KEY_TYPE = 'rsa';

export function run() {
  return generateKeyPairSync(KEY_TYPE, { modulusLength: 3072 });
}
