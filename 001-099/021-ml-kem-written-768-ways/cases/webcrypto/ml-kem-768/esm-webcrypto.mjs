import { webcrypto } from 'node:crypto';

// Make an ML-KEM key pair through WebCrypto. ES module, webcrypto imported by name. The control: the name written in the call.
export function run() {
  return webcrypto.subtle.generateKey({ name: 'ML-KEM-768' }, false, ['encapsulateBits', 'decapsulateBits']);
}
