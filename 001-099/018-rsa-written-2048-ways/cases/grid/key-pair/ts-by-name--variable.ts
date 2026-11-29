import { generateKeyPairSync } from 'node:crypto';

// Make an RSA key pair of 3,072 bits. TypeScript, the function imported by name, with types. The name in a variable set on another line.
export function run() {
  let type;
  type = 'rsa';
  return generateKeyPairSync(type, { modulusLength: 3072 });
}
