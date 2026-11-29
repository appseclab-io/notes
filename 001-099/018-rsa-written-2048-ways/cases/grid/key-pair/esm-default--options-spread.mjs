import crypto from 'node:crypto';

// Make an RSA key pair of 3,072 bits. ES module, default import. The options spread from defaults.
const BASE = { modulusLength: 3072 };

export function run() {
  return crypto.generateKeyPairSync('rsa', { ...BASE });
}
