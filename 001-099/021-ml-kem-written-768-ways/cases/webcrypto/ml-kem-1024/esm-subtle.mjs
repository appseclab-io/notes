import { subtle } from 'node:crypto';

// Make an ML-KEM key pair through WebCrypto. ES module, subtle imported by name. The control: the name written in the call.
export function run() {
  return subtle.generateKey({ name: 'ML-KEM-1024' }, false, ['encapsulateBits', 'decapsulateBits']);
}
