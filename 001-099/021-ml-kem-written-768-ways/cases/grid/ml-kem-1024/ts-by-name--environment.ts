import { generateKeyPairSync } from 'node:crypto';

// Make an ML-KEM key pair. TypeScript, the function imported by name. The name from an environment variable the run does not set, with the same name as the default.
export function run() {
  return generateKeyPairSync(process.env.KEM_ALGORITHM || 'ml-kem-1024');
}
