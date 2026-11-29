import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const crypto = require('node:crypto');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. ES module, require made with createRequire. The control: written in the call.
export function run({ privateKey, data }) {
  return crypto.createSign('RSA-SHA256').update(data).sign(privateKey);
}
