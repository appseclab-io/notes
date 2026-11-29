import { webcrypto } from 'node:crypto';
import { RSA_KEY } from './settings.mjs';

// Make an RSA key pair of 3,072 bits through WebCrypto. ES module, webcrypto imported by name. The object from another file of the project.
export function run() {
  return webcrypto.subtle.generateKey(RSA_KEY, false, ['sign', 'verify']);
}
