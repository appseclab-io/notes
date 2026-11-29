import { CompactEncrypt as TokenSealer } from 'jose';
import settings from './settings.mjs';

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. ES module, the class imported under another name. The name from another file of the project.
export function run({ publicKey, secret }) {
  return new TokenSealer(secret).setProtectedHeader({ alg: settings.keyAlgorithm, enc: 'A256GCM' }).encrypt(publicKey);
}
