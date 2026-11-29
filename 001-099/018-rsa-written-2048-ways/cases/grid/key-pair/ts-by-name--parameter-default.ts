import { generateKeyPairSync } from 'node:crypto';

// Make an RSA key pair of 3,072 bits. TypeScript, the function imported by name, with types. The name in a parameter with a default value.
export function run(_input: unknown, type = 'rsa') {
  return generateKeyPairSync(type, { modulusLength: 3072 });
}
