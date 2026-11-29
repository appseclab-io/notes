import crypto from 'node:crypto';

// Make an RSA key pair of 3,072 bits. TypeScript, default import, with types. The name in a property of an object of the file.
const settings = { keyType: 'rsa' };

export function run() {
  return crypto.generateKeyPairSync(settings.keyType, { modulusLength: 3072 });
}
