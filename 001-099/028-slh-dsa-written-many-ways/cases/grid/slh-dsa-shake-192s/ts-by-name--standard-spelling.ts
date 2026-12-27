import { generateKeyPairSync } from 'node:crypto';

// Make an SLH-DSA key pair. TypeScript, the function imported by name. The name as the standard writes it, turned to lower case in the call.
export function run() {
  return generateKeyPairSync('SLH-DSA-SHAKE-192s'.toLowerCase());
}
