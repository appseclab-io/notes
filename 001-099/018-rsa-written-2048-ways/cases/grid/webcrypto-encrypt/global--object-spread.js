// Encrypt with RSA through WebCrypto: RSA-OAEP. The global crypto, with no import. The object spread from a base.
const BASE = { name: 'RSA-OAEP' };

function run({ encryptionKey, secret }) {
  return crypto.subtle.encrypt({ ...BASE }, encryptionKey, secret);
}

module.exports = { run };
