const { subtle } = globalThis.crypto;

// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle taken by name from the global. The object as the first item of a list.
const CHOICES = [{ name: 'RSA-OAEP' }];

function run({ encryptionKey, secret }) {
  return subtle.encrypt(CHOICES[0], encryptionKey, secret);
}

module.exports = { run };
