import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { CompactEncrypt } = require('jose');

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. ES module, require made with createRequire. The name as the first item of a list.
const ALLOWED = ['RSA-OAEP-256', 'RSA-OAEP'];

export function run({ publicKey, secret }) {
  return new CompactEncrypt(secret).setProtectedHeader({ alg: ALLOWED[0], enc: 'A256GCM' }).encrypt(publicKey);
}
