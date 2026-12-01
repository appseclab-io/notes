import crypto from 'node:crypto';

// Make an ML-KEM key pair. ES module, default import. The control: the name written in the call.
export function run() {
  return crypto.generateKeyPairSync('ml-kem-1024');
}
