import { subtle } from 'node:crypto';
import { RSA_KEY } from './settings.mjs';

// Make an RSA key pair of 3,072 bits through WebCrypto. ES module, subtle imported by name. The object from another file of the project.
export function run() {
  return subtle.generateKey(RSA_KEY, false, ['sign', 'verify']);
}
