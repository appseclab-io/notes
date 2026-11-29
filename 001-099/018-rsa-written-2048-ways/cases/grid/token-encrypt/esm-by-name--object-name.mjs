import { CompactEncrypt } from 'jose';

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. ES module, the class imported by name. The object under a name, inside the function.
export function run({ publicKey, secret }) {
  const header = { alg: 'RSA-OAEP-256', enc: 'A256GCM' };
  return new CompactEncrypt(secret).setProtectedHeader(header).encrypt(publicKey);
}
