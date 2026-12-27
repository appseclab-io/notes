import { generateKeyPairSync } from 'node:crypto';

// Make an SLH-DSA key pair. ES module, the function imported by name. The name as two strings joined with +.
export function run() {
  return generateKeyPairSync('slh-dsa-shake-' + '192f');
}
