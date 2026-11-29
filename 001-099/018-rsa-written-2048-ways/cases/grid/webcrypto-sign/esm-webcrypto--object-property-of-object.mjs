import { webcrypto } from 'node:crypto';

// Sign with RSA through WebCrypto: RSA-PSS. ES module, webcrypto imported by name. The object in a property of an object of the file.
const settings = { signing: { name: 'RSA-PSS', saltLength: 32 } };

export function run({ signingKey, data }) {
  return webcrypto.subtle.sign(settings.signing, signingKey, data);
}
