import crypto from 'node:crypto';

// Encrypt with RSA through WebCrypto: RSA-OAEP. ES module, default import of the module. The object in a property of an object of the file.
const settings = { sealing: { name: 'RSA-OAEP' } };

export function run({ encryptionKey, secret }) {
  return crypto.subtle.encrypt(settings.sealing, encryptionKey, secret);
}
