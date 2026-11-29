// Encrypt with RSA through WebCrypto: RSA-OAEP. The global crypto, with no import. The object as the first item of a list.
const CHOICES = [{ name: 'RSA-OAEP' }];

function run({ encryptionKey, secret }) {
  return crypto.subtle.encrypt(CHOICES[0], encryptionKey, secret);
}

module.exports = { run };
