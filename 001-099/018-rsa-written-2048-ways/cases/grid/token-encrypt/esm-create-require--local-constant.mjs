import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { CompactEncrypt } = require('jose');

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. ES module, require made with createRequire. The name in a constant inside the function.
export function run({ publicKey, secret }) {
  const algorithm = 'RSA-OAEP-256';
  return new CompactEncrypt(secret).setProtectedHeader({ alg: algorithm, enc: 'A256GCM' }).encrypt(publicKey);
}
