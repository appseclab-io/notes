import { CompactEncrypt as TokenSealer } from 'jose';

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. ES module, the class imported under another name. The control: written in the call.
export function run({ publicKey, secret }) {
  return new TokenSealer(secret).setProtectedHeader({ alg: 'RSA-OAEP-256', enc: 'A256GCM' }).encrypt(publicKey);
}
