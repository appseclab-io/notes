import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const crypto = require('node:crypto');

// Make an RSA key pair of 3,072 bits. ES module, require made with createRequire. The control: written in the call.
export function run() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
}
