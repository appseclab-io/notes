import { generateKeyPairSync } from 'node:crypto';

// Make an SLH-DSA key pair. ES module, the function imported by name. The name from an environment variable the run does not set, with the same name as the default.
export function run() {
  return generateKeyPairSync(process.env.SIGNATURE_ALGORITHM || 'slh-dsa-shake-256f');
}
