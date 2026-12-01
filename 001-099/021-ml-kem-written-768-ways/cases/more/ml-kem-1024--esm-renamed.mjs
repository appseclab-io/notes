import { generateKeyPairSync as newKeyPair } from 'node:crypto';

// Make an ML-KEM key pair. ES module, the function imported under another name. The control: the name written in the call.
export function run() {
  return newKeyPair('ml-kem-1024');
}
