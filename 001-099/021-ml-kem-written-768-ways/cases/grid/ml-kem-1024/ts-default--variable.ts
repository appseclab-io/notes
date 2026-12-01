import crypto from 'node:crypto';

// Make an ML-KEM key pair. TypeScript, default import. The name in a variable set on another line.
export function run() {
  let type;
  type = 'ml-kem-1024';
  return crypto.generateKeyPairSync(type);
}
