import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const crypto = require('node:crypto');

// Make an SLH-DSA key pair. ES module, require made with createRequire. The control: the name written in the call.
export function run() {
  return crypto.generateKeyPairSync('slh-dsa-shake-256f');
}
