import crypto from 'node:crypto';

// Make an RSA key pair of 3,072 bits. TypeScript, default import, with types. The name as the first item of a list.
const ALLOWED = ['rsa', 'rsa-pss'];

export function run() {
  return crypto.generateKeyPairSync(ALLOWED[0], { modulusLength: 3072 });
}
