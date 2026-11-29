import { CompactEncrypt } from 'jose';

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. ES module, the class imported by name. The name in a constant of the file.
const KEY_ALGORITHM = 'RSA-OAEP-256';

export function run({ publicKey, secret }) {
  return new CompactEncrypt(secret).setProtectedHeader({ alg: KEY_ALGORITHM, enc: 'A256GCM' }).encrypt(publicKey);
}
