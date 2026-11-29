import { generateKeyPairSync } from 'node:crypto';

// Make an RSA key pair of 3,072 bits. TypeScript, the function imported by name, with types. The options returned by a function.
function keyOptions() {
  return { modulusLength: 3072 };
}

export function run() {
  return generateKeyPairSync('rsa', keyOptions());
}
