import crypto from 'node:crypto';

// Sign with RSA through WebCrypto: RSA-PSS. ES module, default import of the module. The name in lower case.
export function run({ signingKey, data }) {
  return crypto.subtle.sign({ name: 'rsa-pss', saltLength: 32 }, signingKey, data);
}
