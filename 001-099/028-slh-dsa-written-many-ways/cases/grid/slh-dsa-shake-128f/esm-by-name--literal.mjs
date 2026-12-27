import { generateKeyPairSync } from 'node:crypto';

// Make an SLH-DSA key pair. ES module, the function imported by name. The control: the name written in the call.
export function run() {
  return generateKeyPairSync('slh-dsa-shake-128f');
}
