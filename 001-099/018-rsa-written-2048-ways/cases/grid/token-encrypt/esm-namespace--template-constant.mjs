import * as jose from 'jose';

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. ES module, namespace import. The name in a template literal with a constant inside.
export function run({ publicKey, secret }) {
  const bits = 256;
  return new jose.CompactEncrypt(secret).setProtectedHeader({ alg: `RSA-OAEP-${bits}`, enc: 'A256GCM' }).encrypt(publicKey);
}
