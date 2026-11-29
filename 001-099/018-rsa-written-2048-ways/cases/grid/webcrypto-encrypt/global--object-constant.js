// Encrypt with RSA through WebCrypto: RSA-OAEP. The global crypto, with no import. The object in a constant of the file.
const RSA_OAEP = { name: 'RSA-OAEP' };

function run({ encryptionKey, secret }) {
  return crypto.subtle.encrypt(RSA_OAEP, encryptionKey, secret);
}

module.exports = { run };
