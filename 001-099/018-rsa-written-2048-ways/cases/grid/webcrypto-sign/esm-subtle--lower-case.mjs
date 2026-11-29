import { subtle } from 'node:crypto';

// Sign with RSA through WebCrypto: RSA-PSS. ES module, subtle imported by name. The name in lower case.
export function run({ signingKey, data }) {
  return subtle.sign({ name: 'rsa-pss', saltLength: 32 }, signingKey, data);
}
