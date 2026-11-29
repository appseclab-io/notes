import { generateKeyPairSync } from 'node:crypto';

// Make an RSA key pair of 3,072 bits. TypeScript, the function imported by name, with types. The name as the first item of a list.
const ALLOWED = ['rsa', 'rsa-pss'];

export function run() {
  return generateKeyPairSync(ALLOWED[0], { modulusLength: 3072 });
}
