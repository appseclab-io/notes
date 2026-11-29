import * as jose from 'jose';

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. ES module, namespace import. The name in a property of a frozen object.
const settings = Object.freeze({ keyAlgorithm: 'RSA-OAEP-256' });

export function run({ publicKey, secret }) {
  return new jose.CompactEncrypt(secret).setProtectedHeader({ alg: settings.keyAlgorithm, enc: 'A256GCM' }).encrypt(publicKey);
}
