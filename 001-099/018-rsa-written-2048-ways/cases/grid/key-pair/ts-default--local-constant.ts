import crypto from 'node:crypto';

// Make an RSA key pair of 3,072 bits. TypeScript, default import, with types. The name in a constant inside the function.
export function run() {
  const type = 'rsa';
  return crypto.generateKeyPairSync(type, { modulusLength: 3072 });
}
