import { webcrypto } from 'node:crypto';

// Sign with RSA through WebCrypto: RSA-PSS. ES module, webcrypto imported by name. The name in lower case.
export function run({ signingKey, data }) {
  return webcrypto.subtle.sign({ name: 'rsa-pss', saltLength: 32 }, signingKey, data);
}
