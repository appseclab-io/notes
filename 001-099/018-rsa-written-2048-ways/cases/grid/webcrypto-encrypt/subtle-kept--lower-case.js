const subtle = crypto.subtle;

// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle of the global kept in a constant. The name in lower case.
function run({ encryptionKey, secret }) {
  return subtle.encrypt({ name: 'rsa-oaep' }, encryptionKey, secret);
}

module.exports = { run };
