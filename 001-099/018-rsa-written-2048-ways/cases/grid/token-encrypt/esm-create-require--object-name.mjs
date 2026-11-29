import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { CompactEncrypt } = require('jose');

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. ES module, require made with createRequire. The object under a name, inside the function.
export function run({ publicKey, secret }) {
  const header = { alg: 'RSA-OAEP-256', enc: 'A256GCM' };
  return new CompactEncrypt(secret).setProtectedHeader(header).encrypt(publicKey);
}
