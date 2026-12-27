import { generateKeyPairSync } from 'node:crypto';

// Make an SLH-DSA key pair. TypeScript, the function imported by name. One of two names, by a flag the run leaves unset.
export function run(_input: unknown, fallback?: boolean) {
  return generateKeyPairSync(fallback ? 'slh-dsa-shake-128s' : 'slh-dsa-shake-192s');
}
