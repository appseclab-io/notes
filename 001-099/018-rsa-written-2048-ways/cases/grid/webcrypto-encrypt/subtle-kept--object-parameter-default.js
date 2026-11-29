const subtle = crypto.subtle;

// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle of the global kept in a constant. The object in a parameter with a default value.
function run({ encryptionKey, secret }, algorithm = { name: 'RSA-OAEP' }) {
  return subtle.encrypt(algorithm, encryptionKey, secret);
}

module.exports = { run };
