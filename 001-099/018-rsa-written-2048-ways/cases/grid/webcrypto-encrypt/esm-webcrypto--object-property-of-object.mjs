import { webcrypto } from 'node:crypto';

// Encrypt with RSA through WebCrypto: RSA-OAEP. ES module, webcrypto imported by name. The object in a property of an object of the file.
const settings = { sealing: { name: 'RSA-OAEP' } };

export function run({ encryptionKey, secret }) {
  return webcrypto.subtle.encrypt(settings.sealing, encryptionKey, secret);
}
