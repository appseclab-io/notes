import crypto from 'node:crypto';

// Make an ML-KEM key pair through WebCrypto. ES module, default import of the module. The control: the name written in the call.
export function run() {
  return crypto.subtle.generateKey({ name: 'ML-KEM-1024' }, false, ['encapsulateBits', 'decapsulateBits']);
}
