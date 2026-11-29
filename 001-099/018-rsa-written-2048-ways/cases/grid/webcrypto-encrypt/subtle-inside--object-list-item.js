// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle taken inside the function. The object as the first item of a list.
const CHOICES = [{ name: 'RSA-OAEP' }];

function run({ encryptionKey, secret }) {
  const { subtle } = crypto;
  return subtle.encrypt(CHOICES[0], encryptionKey, secret);
}

module.exports = { run };
