import { generateKeyPairSync } from 'node:crypto';

// Make an RSA key pair of 3,072 bits. TypeScript, the function imported by name, with types. The name from an environment variable, with a default.
export function run() {
  return generateKeyPairSync(process.env.KEY_TYPE || 'rsa', { modulusLength: 3072 });
}
