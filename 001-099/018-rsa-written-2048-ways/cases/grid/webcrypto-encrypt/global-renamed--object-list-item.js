const webCrypto = globalThis.crypto;

// Encrypt with RSA through WebCrypto: RSA-OAEP. The global under another name. The object as the first item of a list.
const CHOICES = [{ name: 'RSA-OAEP' }];

function run({ encryptionKey, secret }) {
  return webCrypto.subtle.encrypt(CHOICES[0], encryptionKey, secret);
}

module.exports = { run };
