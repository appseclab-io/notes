import { generateKeyPairSync } from 'node:crypto';

// Make an RSA key pair of 3,072 bits. ES module, the function imported by name. The options returned by a function.
function keyOptions() {
  return { modulusLength: 3072 };
}

export function run() {
  return generateKeyPairSync('rsa', keyOptions());
}
