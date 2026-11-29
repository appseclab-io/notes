import crypto from 'node:crypto';

// Make an RSA key pair of 3,072 bits. TypeScript, default import, with types. The name in a constant of the file.
const KEY_TYPE = 'rsa';

export function run() {
  return crypto.generateKeyPairSync(KEY_TYPE, { modulusLength: 3072 });
}
