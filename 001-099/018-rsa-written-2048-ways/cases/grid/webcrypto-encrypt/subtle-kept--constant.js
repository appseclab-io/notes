const subtle = crypto.subtle;

// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle of the global kept in a constant. The name in a constant of the file.
const ALGORITHM_NAME = 'RSA-OAEP';

function run({ encryptionKey, secret }) {
  return subtle.encrypt({ name: ALGORITHM_NAME }, encryptionKey, secret);
}

module.exports = { run };
