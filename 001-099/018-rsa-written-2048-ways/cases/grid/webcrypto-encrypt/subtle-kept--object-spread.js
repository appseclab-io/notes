const subtle = crypto.subtle;

// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle of the global kept in a constant. The object spread from a base.
const BASE = { name: 'RSA-OAEP' };

function run({ encryptionKey, secret }) {
  return subtle.encrypt({ ...BASE }, encryptionKey, secret);
}

module.exports = { run };
