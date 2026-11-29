import { CompactEncrypt as TokenSealer } from 'jose';

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. ES module, the class imported under another name. The name in a variable set on another line.
export function run({ publicKey, secret }) {
  let algorithm;
  algorithm = 'RSA-OAEP-256';
  return new TokenSealer(secret).setProtectedHeader({ alg: algorithm, enc: 'A256GCM' }).encrypt(publicKey);
}
