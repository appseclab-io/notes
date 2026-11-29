const subtle = crypto.subtle;

// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle of the global kept in a constant. The object in a constant of the file.
const RSA_OAEP = { name: 'RSA-OAEP' };

function run({ encryptionKey, secret }) {
  return subtle.encrypt(RSA_OAEP, encryptionKey, secret);
}

module.exports = { run };
