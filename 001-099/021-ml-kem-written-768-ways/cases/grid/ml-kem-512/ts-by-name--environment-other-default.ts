import { generateKeyPairSync } from 'node:crypto';

// Make an ML-KEM key pair. TypeScript, the function imported by name. The name from an environment variable the run sets. The default in the code is another level.
export function run() {
  return generateKeyPairSync(process.env.KEM_ALGORITHM || 'ml-kem-1024');
}
