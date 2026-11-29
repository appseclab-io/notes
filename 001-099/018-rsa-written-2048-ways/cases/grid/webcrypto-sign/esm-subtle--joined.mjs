import { subtle } from 'node:crypto';

// Sign with RSA through WebCrypto: RSA-PSS. ES module, subtle imported by name. The name as two strings joined with +.
export function run({ signingKey, data }) {
  return subtle.sign({ name: 'RSA-' + 'PSS', saltLength: 32 }, signingKey, data);
}
