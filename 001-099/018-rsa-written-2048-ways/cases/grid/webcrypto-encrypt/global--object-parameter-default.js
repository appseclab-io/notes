// Encrypt with RSA through WebCrypto: RSA-OAEP. The global crypto, with no import. The object in a parameter with a default value.
function run({ encryptionKey, secret }, algorithm = { name: 'RSA-OAEP' }) {
  return crypto.subtle.encrypt(algorithm, encryptionKey, secret);
}

module.exports = { run };
