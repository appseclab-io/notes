import { generateKeyPairSync } from 'node:crypto';

// Make an RSA key pair of 3,072 bits. ES module, the function imported by name. The control: written in the call.
export function run() {
  return generateKeyPairSync('rsa', { modulusLength: 3072 });
}
