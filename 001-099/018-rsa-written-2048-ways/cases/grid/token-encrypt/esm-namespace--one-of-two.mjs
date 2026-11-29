import * as jose from 'jose';

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. ES module, namespace import. One of two names, both RSA.
export function run({ publicKey, secret }, other) {
  return new jose.CompactEncrypt(secret).setProtectedHeader({ alg: other ? 'RSA-OAEP' : 'RSA-OAEP-256', enc: 'A256GCM' }).encrypt(publicKey);
}
