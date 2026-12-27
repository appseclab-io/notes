import { generateKeyPairSync } from 'node:crypto';

// Make an SLH-DSA key pair. TypeScript, the function imported by name. The name returned by a function of the file.
function signatureName() {
  return 'slh-dsa-shake-192f';
}

export function run() {
  return generateKeyPairSync(signatureName());
}
