import crypto from 'node:crypto';

// Make an SLH-DSA key pair. TypeScript, default import. One of two names, by a flag the run leaves unset.
export function run(_input: unknown, fallback?: boolean) {
  return crypto.generateKeyPairSync(fallback ? 'slh-dsa-shake-128f' : 'slh-dsa-shake-192f');
}
