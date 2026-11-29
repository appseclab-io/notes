import * as jose from 'jose';

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. ES module, namespace import. The object spread from a base.
const BASE = { alg: 'RSA-OAEP-256', enc: 'A256GCM' };

export function run({ publicKey, secret }) {
  return new jose.CompactEncrypt(secret).setProtectedHeader({ ...BASE }).encrypt(publicKey);
}
