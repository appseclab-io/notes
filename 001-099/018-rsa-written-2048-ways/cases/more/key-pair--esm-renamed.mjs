import { generateKeyPairSync as newKeyPair } from 'node:crypto';

// Make an RSA key pair of 3,072 bits. ES module, the function imported under another name. The control: written in the call.
export function run() {
  return newKeyPair('rsa', { modulusLength: 3072 });
}
