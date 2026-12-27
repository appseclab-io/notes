import { generateKeyPairSync } from 'node:crypto';

// Make an SLH-DSA key pair. TypeScript, the function imported by name. The name from an environment variable the run sets. The default in the code is another level.
export function run() {
  return generateKeyPairSync(process.env.SIGNATURE_ALGORITHM || 'slh-dsa-shake-128f');
}
