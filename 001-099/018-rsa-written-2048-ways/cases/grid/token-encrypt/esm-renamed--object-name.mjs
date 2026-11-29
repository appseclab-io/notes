import { CompactEncrypt as TokenSealer } from 'jose';

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. ES module, the class imported under another name. The object under a name, inside the function.
export function run({ publicKey, secret }) {
  const header = { alg: 'RSA-OAEP-256', enc: 'A256GCM' };
  return new TokenSealer(secret).setProtectedHeader(header).encrypt(publicKey);
}
