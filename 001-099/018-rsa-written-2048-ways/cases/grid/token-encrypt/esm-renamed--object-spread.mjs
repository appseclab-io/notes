import { CompactEncrypt as TokenSealer } from 'jose';

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. ES module, the class imported under another name. The object spread from a base.
const BASE = { alg: 'RSA-OAEP-256', enc: 'A256GCM' };

export function run({ publicKey, secret }) {
  return new TokenSealer(secret).setProtectedHeader({ ...BASE }).encrypt(publicKey);
}
