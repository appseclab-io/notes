import { generateKeyPairSync } from 'node:crypto';

// Make an SLH-DSA key pair. ES module, the function imported by name. The name in a constant of the file.
const SIGNATURE = 'slh-dsa-shake-256f';

export function run() {
  return generateKeyPairSync(SIGNATURE);
}
