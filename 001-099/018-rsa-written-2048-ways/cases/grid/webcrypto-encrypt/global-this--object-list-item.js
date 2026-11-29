// Encrypt with RSA through WebCrypto: RSA-OAEP. globalThis.crypto. The object as the first item of a list.
const CHOICES = [{ name: 'RSA-OAEP' }];

function run({ encryptionKey, secret }) {
  return globalThis.crypto.subtle.encrypt(CHOICES[0], encryptionKey, secret);
}

module.exports = { run };
