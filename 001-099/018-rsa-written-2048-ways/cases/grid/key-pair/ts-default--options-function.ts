import crypto from 'node:crypto';

// Make an RSA key pair of 3,072 bits. TypeScript, default import, with types. The options returned by a function.
function keyOptions() {
  return { modulusLength: 3072 };
}

export function run() {
  return crypto.generateKeyPairSync('rsa', keyOptions());
}
