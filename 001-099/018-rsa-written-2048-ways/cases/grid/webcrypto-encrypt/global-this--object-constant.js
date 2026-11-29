// Encrypt with RSA through WebCrypto: RSA-OAEP. globalThis.crypto. The object in a constant of the file.
const RSA_OAEP = { name: 'RSA-OAEP' };

function run({ encryptionKey, secret }) {
  return globalThis.crypto.subtle.encrypt(RSA_OAEP, encryptionKey, secret);
}

module.exports = { run };
