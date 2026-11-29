import crypto from 'node:crypto';

// Make an RSA key pair of 3,072 bits. TypeScript, default import, with types. The options spread from defaults.
const BASE = { modulusLength: 3072 };

export function run() {
  return crypto.generateKeyPairSync('rsa', { ...BASE });
}
