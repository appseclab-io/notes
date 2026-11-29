import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { CompactEncrypt } = require('jose');

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. ES module, require made with createRequire. The object spread from a base.
const BASE = { alg: 'RSA-OAEP-256', enc: 'A256GCM' };

export function run({ publicKey, secret }) {
  return new CompactEncrypt(secret).setProtectedHeader({ ...BASE }).encrypt(publicKey);
}
