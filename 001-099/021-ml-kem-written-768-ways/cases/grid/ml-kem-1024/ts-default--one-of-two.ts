import crypto from 'node:crypto';

// Make an ML-KEM key pair. TypeScript, default import. One of two names, by a flag the run leaves unset.
export function run(_input: unknown, fallback?: boolean) {
  return crypto.generateKeyPairSync(fallback ? 'ml-kem-768' : 'ml-kem-1024');
}
