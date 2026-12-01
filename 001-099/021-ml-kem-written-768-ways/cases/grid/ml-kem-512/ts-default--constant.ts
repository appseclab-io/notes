import crypto from 'node:crypto';

// Make an ML-KEM key pair. TypeScript, default import. The name in a constant of the file.
const KEM = 'ml-kem-512';

export function run() {
  return crypto.generateKeyPairSync(KEM);
}
