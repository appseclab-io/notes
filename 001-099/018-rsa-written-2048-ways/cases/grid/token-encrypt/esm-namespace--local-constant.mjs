import * as jose from 'jose';

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. ES module, namespace import. The name in a constant inside the function.
export function run({ publicKey, secret }) {
  const algorithm = 'RSA-OAEP-256';
  return new jose.CompactEncrypt(secret).setProtectedHeader({ alg: algorithm, enc: 'A256GCM' }).encrypt(publicKey);
}
