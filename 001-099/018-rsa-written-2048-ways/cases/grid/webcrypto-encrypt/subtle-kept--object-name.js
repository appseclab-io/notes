const subtle = crypto.subtle;

// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle of the global kept in a constant. The object under a name, inside the function.
function run({ encryptionKey, secret }) {
  const algorithm = { name: 'RSA-OAEP' };
  return subtle.encrypt(algorithm, encryptionKey, secret);
}

module.exports = { run };
