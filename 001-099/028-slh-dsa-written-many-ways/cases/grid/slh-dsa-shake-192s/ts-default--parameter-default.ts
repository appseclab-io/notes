import crypto from 'node:crypto';

// Make an SLH-DSA key pair. TypeScript, default import. The name in a parameter with a default value.
export function run(_input: unknown, type = 'slh-dsa-shake-192s') {
  return crypto.generateKeyPairSync(type);
}
