import * as jose from 'jose';

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. ES module, namespace import. The object under a name, inside the function.
export function run({ publicKey, secret }) {
  const header = { alg: 'RSA-OAEP-256', enc: 'A256GCM' };
  return new jose.CompactEncrypt(secret).setProtectedHeader(header).encrypt(publicKey);
}
