import crypto from 'node:crypto';

// Sign with RSA through WebCrypto: RSA-PSS. ES module, default import of the module. The object in a property of an object of the file.
const settings = { signing: { name: 'RSA-PSS', saltLength: 32 } };

export function run({ signingKey, data }) {
  return crypto.subtle.sign(settings.signing, signingKey, data);
}
