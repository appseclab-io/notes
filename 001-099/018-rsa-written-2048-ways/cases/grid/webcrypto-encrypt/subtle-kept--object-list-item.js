const subtle = crypto.subtle;

// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle of the global kept in a constant. The object as the first item of a list.
const CHOICES = [{ name: 'RSA-OAEP' }];

function run({ encryptionKey, secret }) {
  return subtle.encrypt(CHOICES[0], encryptionKey, secret);
}

module.exports = { run };
