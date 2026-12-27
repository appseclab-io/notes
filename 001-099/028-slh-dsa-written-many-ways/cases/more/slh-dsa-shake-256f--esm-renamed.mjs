import { generateKeyPairSync as newKeyPair } from 'node:crypto';

// Make an SLH-DSA key pair. ES module, the function imported under another name. The control: the name written in the call.
export function run() {
  return newKeyPair('slh-dsa-shake-256f');
}
