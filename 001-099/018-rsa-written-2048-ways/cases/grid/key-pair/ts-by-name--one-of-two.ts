import { generateKeyPairSync } from 'node:crypto';

// Make an RSA key pair of 3,072 bits. TypeScript, the function imported by name, with types. One of two names, both RSA.
export function run(_input: unknown, other?: boolean) {
  return generateKeyPairSync(other ? 'rsa-pss' : 'rsa', { modulusLength: 3072 });
}
