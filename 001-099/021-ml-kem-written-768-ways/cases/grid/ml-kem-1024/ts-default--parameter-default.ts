import crypto from 'node:crypto';

// Make an ML-KEM key pair. TypeScript, default import. The name in a parameter with a default value.
export function run(_input: unknown, type = 'ml-kem-1024') {
  return crypto.generateKeyPairSync(type);
}
