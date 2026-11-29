import crypto from 'node:crypto';

// Make an RSA key pair of 3,072 bits. TypeScript, default import, with types. The options under a name.
export function run() {
  const options = { modulusLength: 3072 };
  return crypto.generateKeyPairSync('rsa', options);
}
