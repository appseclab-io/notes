import { generateKeyPairSync } from 'node:crypto';

// Make an SLH-DSA key pair. TypeScript, the function imported by name. The control: the name written in the call.
export function run() {
  return generateKeyPairSync('slh-dsa-sha2-256f');
}
